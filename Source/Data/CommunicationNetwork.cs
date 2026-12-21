using System.Data.Common;
using System.Net;

namespace Cipherazzi.Data;

public enum NetworkEvidence { Connections, EndpointReports, All }

public sealed class NetworkEndpoint(string address)
{
    public string Address { get; } = address;
    public HashSet<string> Names { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<NetworkEndpoint, NetworkLink> Links { get; } = [];
    public string Caption => Names.Count switch { 0 => "", 1 => Names.First(), _ => $"{Names.Count:N0} names" };
    public override string ToString() => Names.Count == 0 ? Address : $"{Address}  ·  {Caption}";
}

public sealed class NetworkLink(NetworkEndpoint first, NetworkEndpoint second)
{
    public NetworkEndpoint First { get; } = first;
    public NetworkEndpoint Second { get; } = second;
    public List<CommunicationPath> Evidence { get; } = [];
    public long Count { get; private set; }
    public bool Forward { get; private set; }
    public bool Reverse { get; private set; }
    public long Alerts { get; private set; }
    public long Unencrypted { get; private set; }
    public long Partial { get; private set; }
    public string Service { get; private set; } = "";

    internal void Add(CommunicationPath path, NetworkEndpoint source)
    {
        // A provider reporting on the server observes the incoming side of the same link.
        var key = path.Key;
        if (key.LocalRole is "client" or "server")
        {
            if ((key.LocalRole == "client") == (source == First))
                Forward = true;
            else
                Reverse = true;
        }
        var service = key.Protocol.Length > 0 ? key.Protocol : key.Transport;
        if (key.Port > 0)
            service = service.Length == 0 ? $"Port {key.Port}" : $"{service} · {key.Port}";
        if (Evidence.Count == 0)
            Service = service;
        else if (Service != service)
            Service = "";
        Evidence.Add(path);
        Count += path.Count;
        Alerts += path.Alerts;
        Unencrypted += path.Unencrypted;
        Partial += path.Partial;
    }

    public bool Allows(NetworkEndpoint from) => from == First ? Forward : Reverse;
}

public sealed record CommunicationNetwork(NetworkEndpoint[] Endpoints, List<NetworkLink> Links, long Observations)
{
    public static CommunicationNetwork Read(DatabaseSource source, Query query, NetworkEvidence evidence,
        CancellationToken cancellation, DbConnection? connection = null)
    {
        // Read both evidence sources in one snapshot. A matched report and a captured connection are
        // separate records on the same link, each with its own drilldown key.
        using var owned = source.OpenIfNeeded(ref connection, cancellation);
        using var snapshot = evidence == NetworkEvidence.All ? source.BeginRead(connection, cancellation) : null;
        List<CommunicationPath> ReadRows(bool reports) => PathPage.ReadGroups(source, query, reports, "",
            PathOrder.Observations, null, cancellation, connection, snapshot).Rows;
        var rows = ReadRows(evidence == NetworkEvidence.EndpointReports);
        if (evidence == NetworkEvidence.All)
        {
            rows.AddRange(ReadRows(true));
            snapshot!.Commit(cancellation);
        }
        return Build(rows, cancellation);
    }

    internal static CommunicationNetwork Build(IEnumerable<CommunicationPath> rows, CancellationToken cancellation)
    {
        // A socket address identifies the endpoint across ports, processes, capture sessions and roles.
        // Fall back to a reported host only when no address is available. Never join addresses by SNI.
        var nodes = new Dictionary<string, NetworkEndpoint>(StringComparer.OrdinalIgnoreCase);
        NetworkEndpoint Endpoint(string address, string computer, string name)
        {
            if (IPAddress.TryParse(address, out var ip))
            {
                if (ip.IsIPv4MappedToIPv6)
                    ip = ip.MapToIPv4();
                address = ip.ToString();
                if (IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal)
                    address += " @ " + computer;
            }
            if (!nodes.TryGetValue(address, out var node))
                nodes[address] = node = new(address);
            if (name.Length > 0 && !name.Equals(address, StringComparison.OrdinalIgnoreCase) &&
                !IPAddress.TryParse(name, out _))
                node.Names.Add(name.ReplaceLineEndings(" "));
            return node;
        }

        var links = new List<NetworkLink>();
        long observations = 0;
        foreach (var path in rows)
        {
            cancellation.ThrowIfCancellationRequested();
            var key = path.Key;
            var local = key.SourceAddress.Length > 0 ? key.SourceAddress : key.Reports ? key.Computer : "";
            var remote = key.DestinationAddress.Length > 0 ? key.DestinationAddress : key.Peer;
            if (string.IsNullOrWhiteSpace(local) || string.IsNullOrWhiteSpace(remote))
                continue;
            var left = Endpoint(local, key.Computer, "");
            var right = Endpoint(remote, key.Computer, key.Peer);
            if (!left.Links.TryGetValue(right, out var link))
            {
                link = new(left, right);
                left.Links[right] = right.Links[left] = link;
                links.Add(link);
            }
            link.Add(path, left);
            observations += path.Count;
        }
        var endpoints = nodes.Values.OrderBy(node => node.Address, StringComparer.OrdinalIgnoreCase).ToArray();
        return new(endpoints, links, observations);
    }

    // Enumerate distinct endpoint sequences. Parallel observations stay on their link and a cycle never
    // revisits an endpoint. An explicit stack also handles chains deeper than the process call stack.
    public static IEnumerable<NetworkEndpoint[]> Trace(NetworkEndpoint start, NetworkEndpoint end,
        bool eitherDirection, CancellationToken cancellation)
    {
        var visited = new HashSet<NetworkEndpoint>();
        var path = new List<NetworkEndpoint>();
        var stack = new Stack<(NetworkEndpoint[] Choices, int Next)>();
        NetworkEndpoint[] Choices(NetworkEndpoint node)
        {
            var choices = new List<NetworkEndpoint>();
            foreach (var (peer, link) in node.Links)
            {
                cancellation.ThrowIfCancellationRequested();
                if (!visited.Contains(peer) && (eitherDirection || link.Allows(node)))
                    choices.Add(peer);
            }
            if (choices.Count < 2)
                return [.. choices];

            // Search backwards without the current prefix. This prunes entire cyclic branches that
            // could only reach the destination by revisiting an intermediate system.
            var distance = new Dictionary<NetworkEndpoint, int> { [end] = 0 };
            var queue = new Queue<NetworkEndpoint>();
            queue.Enqueue(end);
            while (queue.TryDequeue(out var current))
            {
                foreach (var (peer, link) in current.Links)
                {
                    cancellation.ThrowIfCancellationRequested();
                    if (!visited.Contains(peer) && (eitherDirection || link.Allows(peer)) &&
                        distance.TryAdd(peer, distance[current] + 1))
                        queue.Enqueue(peer);
                }
            }
            return [.. choices.Where(distance.ContainsKey).OrderBy(peer => distance[peer])
                .ThenBy(peer => peer.Address, StringComparer.OrdinalIgnoreCase)];
        }

        if (start == end)
            yield break;
        stack.Push(([start], 0));
        while (stack.TryPop(out var frame))
        {
            cancellation.ThrowIfCancellationRequested();
            if (frame.Next == frame.Choices.Length)
            {
                if (path.Count > 0)
                {
                    visited.Remove(path[^1]);
                    path.RemoveAt(path.Count - 1);
                }
                continue;
            }
            var node = frame.Choices[frame.Next];
            stack.Push((frame.Choices, frame.Next + 1));
            if (node == end)
            {
                yield return [.. path, end];
                continue;
            }
            visited.Add(node);
            path.Add(node);
            stack.Push((Choices(node), 0));
        }
    }
}
