# Cipherazzi

Cipherazzi helps you investigate how applications and servers use network encryption on Windows. See which TLS versions and algorithms connections negotiate, which local processes are involved, and which public certificates appear. Use the desktop Viewer to investigate individual connections, compare post-quantum readiness, and check captured traffic against your policies.

## Get started on Windows

1. Download `Cipherazzi-win-x64.msi` and open it on an x64 Windows PC. Keep **Collector** and **Viewer** selected and approve the administrator prompt. The Collector starts in the background when setup finishes. [Get the installer from GitHub Releases](https://github.com/NoMoreFood/Cipherazzi/releases).
2. Open **Cipherazzi Viewer** from the Start menu. Choose **Connect**, select **SQLite**, then browse to the default capture journal, `C:\ProgramData\Cipherazzi\capture.db`.
3. With **Live** enabled, open a new HTTPS connection from the app you want to investigate. In **Connections**, search for the server name or process and select a row to see its details.
4. If the connection is missing, try **Refresh** and check **Capture health** for the active capture source or signs of packet loss. [Troubleshoot a capture](docs/Viewer.md#check-a-quiet-or-incomplete-capture).

To review captures from another computer, you can install **Viewer** by itself. It opens existing SQLite journals and connects to shared SQL Server or PostgreSQL databases.

## Understand what you see

A visible TLS server hello shows which settings the server selected. Use endpoint telemetry for reported handshake completion or peer verification. If a field is empty, check which sources can supply it before drawing a conclusion. [Capture coverage and limitations](docs/Coverage.md).

## Protocol support

Ordinary capture stores connection metadata and public certificates when visible. Start capture before opening the connection to see its negotiation. Several application parsers look only on specific service ports. A port-only hint is tentative.

### Secure transports and VPNs

| Protocol | Evidence from packets | Inspection limits |
| --- | --- | --- |
| SSL 2.0 over TCP | Clear hellos, cipher offers and choice, public server certificates, and errors when present. | Resumed sessions can omit the certificate and cipher choice. |
| SSL 3.0 and TLS 1.0–1.3 over TCP | Visible hellos, algorithm offers and selections, extensions, and public certificates sent in cleartext. Direct and upgraded TLS can be detected on any TCP port. | TLS 1.3 encrypts certificates, handshake signatures, and the selected application protocol (ALPN). Encrypted Client Hello (ECH) hides the inner server name. |
| QUIC v1 and v2 | Initial TLS hellos, Retry, visible connection IDs, and paths associated using known IDs. | Later handshake fields and application traffic are encrypted. |
| IETF QUIC drafts 27–34 | Draft number, Initial TLS hellos, Retry, and visible connection IDs and paths. | Earlier drafts and HTTP Spy decoding of draft traffic are outside coverage. |
| Google QUIC (Q034–Q043 and Q046) | Version, connection ID, server name, and AEAD and key exchange offers in a client hello (CHLO). Later hellos can supply offers missing from the first. | Requires a complete CHLO in a single frame on crypto stream 1. Server selections and encrypted traffic are outside inspection. |
| DTLS 1.0, 1.2, and 1.3, including DTLS-SRTP | Clear hellos and cookies, SRTP profile offers, and visible DTLS 1.0/1.2 profile selections. | DTLS 1.3 encrypts the SRTP profile selection. SRTP media is outside inspection. |
| SCTP | INIT and INIT ACK stream counts and authentication parameters, COOKIE ECHO and ACK, AUTH key IDs and HMAC algorithms, and visible DTLS hello fields. | DTLS requires a complete hello in an unfragmented DATA or I-DATA chunk. Authentication tags are unverified. |
| SSH 1.x | Identification strings, server and host RSA key sizes, authentication mask, cipher offers, and the client's cipher choice. | A 1.99 banner can also precede SSH 2.0. Session keys and encrypted login traffic are outside inspection. |
| SSH 2.0 | Initial algorithm offers, selections when client and server roles are known, NEWKEYS, and supported host-key fingerprints and OpenSSH host certificate metadata. | Host-key trust is unverified. Encrypted logins and rekeying are outside inspection. |
| WireGuard over UDP | Handshake message types and the protocol's fixed algorithms. | Peer identity and tunnel contents are outside packet evidence. |
| IKEv1 and IKEv2 | Clear IKEv1 phase-one and IKEv2 SA_INIT proposals and selections. | Protected authentication and established tunnel state require other evidence. |
| IPsec ESP and AH, including UDP-encapsulated ESP | Security Parameters Index (SPI) values, sequence numbers, and packet counts. | Live Windows security associations can add algorithm metadata. Packet authenticity is unverified. |
| OpenVPN over UDP or TCP | Clear control messages and embedded TLS negotiation. | `tls-auth`, `tls-crypt`, and data-channel decoding are outside coverage. |
| PPTP | TCP control messages, version, call IDs and results, plus enhanced GRE call IDs and visible PPP authentication and MPPE options. | Control and GRE appear separately. PPP proposals and acknowledgments are distinct. Credentials and protected payloads are excluded. |
| L2TP | L2TPv2 and v3 control messages over UDP, native L2TPv3 control over IP, tunnel or session IDs, and authentication indicators. Visible L2TPv2 PPP negotiation includes authentication and MPPE options. | PPP inspection requires UDP port 1701. L2TPv3 data and hidden attribute values are outside inspection. When IPsec conceals the tunnel, only the outer IPsec evidence is available. |
| MACsec | Ethernet endpoints, VLAN IDs, encryption flag, association number, first and last packet numbers, and the secure channel identifier when present. | Requires Ethernet frames with a visible security tag and space for a 16-byte integrity check value. The WinDivert fallback captures IP traffic only. Keys and integrity verification are outside coverage. |

### Application and authentication protocols

| Protocol | Evidence from packets | Inspection limits |
| --- | --- | --- |
| HTTP/1.0, HTTP/1.1, and cleartext HTTP/2 | Methods, hosts, status codes, Basic/NTLM/Negotiate indicators, CONNECT tunnels, upgrades, and WinRM message-encryption indicators. | Request targets and bodies require HTTP Spy. WebSocket coverage ends at the upgrade. |
| HTTPS and HTTP/3 | Visible TLS or QUIC handshake metadata, including ALPN offers. | Decoded requests and responses require HTTP Spy. |
| SMTP, IMAP, POP3, and FTP | Visible login mechanisms and TLS upgrade evidence for STARTTLS, STLS, or AUTH TLS. | Credential values, mail, and file contents are outside collection. |
| XMPP | StartTLS offers, requests, and results on TCP ports 5222 and 5269. | Message stanzas and login contents are outside inspection. |
| LDAP over TCP or UDP, and LDAPS | TCP bind methods and results, StartTLS, and visible SASL signing and sealing. Supports selected LDAP messages over UDP and TLS hello evidence for LDAPS. | Directory contents and encrypted LDAP payloads are outside inspection. |
| Kerberos and kpasswd over TCP or UDP | AS and TGS exchanges, KRB-ERROR, and password-change metadata, including visible encryption types and service principals. | Ticket contents and authenticated password-change results stay encrypted. |
| SMB1 and SMB 2.x/3.x over TCP or NetBIOS session framing | Dialects, signing flags, SMB 3.1.1 algorithm negotiation, transform framing, and SESSION_SETUP evidence, including supported SPNEGO, NTLM, and Kerberos fields. | Capability flags describe what peers support. File contents, credential values, and signature verification are outside inspection. |
| SMB Direct over iWARP, RoCEv1, or RoCEv2 | SMB and RDMA negotiation, including transport limits and signing-transform descriptors. | Depends on RDMA frames being visible at the capture layer. |
| SMB over QUIC | QUIC handshake metadata and an explicit `smb` ALPN offer. A matched endpoint report can confirm selection. | The offer alone cannot establish that SMB was selected. SMB negotiation, file operations, and contents remain encrypted. |
| DCE/RPC over TCP and supported SMB named pipes | Bind negotiation, authentication services, and declared protection levels. | RPC calls and encrypted stubs are outside inspection. |
| RDP over TCP | X.224 security negotiation, Standard RDP encryption method and level, and visible TLS under Enhanced RDP Security. | CredSSP authentication and desktop session payloads are outside inspection. |
| RDP-UDP | Transport version, requested reliable or lossy mode, MTUs, and visible TLS or DTLS hello offers and selections, including reliable RDP-UDP2 traffic. | Capture the SYN exchange to identify the data format. Gaps in reliable data can hide the hello. Desktop traffic is outside inspection. |
| SQL Server (TDS) | PRELOGIN settings, TLS transitions, and unencrypted LOGIN7 presence. Reports login-only or session-wide encryption, no encryption, or incompatible settings when both settings and peer roles are known. | Login and query contents are outside inspection. |
| PostgreSQL and MySQL | Startup encryption requests or capability flags, TLS transitions, and visible authentication methods. | Password values, queries, and query results are outside startup inspection. |
| DNS over TCP or UDP, DNS over TLS (DoT), and DNS over QUIC (DoQ) | Plain DNS question types and response codes on port 53. Visible ALPN or port 853 can indicate DoT or DoQ. | Plain DNS names and record contents are excluded. DoT and DoQ payloads stay encrypted. |
| RADIUS over UDP and 802.1X EAPOL over Ethernet | RADIUS operations on UDP ports 1812, 1813, 1645, and 1646, or EAPOL message types on Ethernet. Both can expose EAP methods and EAP-TLS, EAP-TTLS, or PEAP hello metadata. | TLS hello evidence requires a complete hello in one EAP message. EAPOL-Key frames and tunneled authentication are outside inspection. |
| SNMPv1, SNMPv2c, and SNMPv3 over UDP | Version and, for SNMPv3, the security model and declared authentication/privacy level. Checks UDP ports 161 and 162. | Community strings, identities, and variable bindings are outside collection. |
| STUN and TURN over UDP | Supported control methods, ICE roles, and presence of message-integrity attributes. | TURN relay data and integrity verification are outside inspection. |
| Redis | Recognized initial RESP command and `AUTH` presence on TCP ports 6379 and 6380. | Command arguments and later commands are outside collection. |
| MongoDB | Selected startup or authentication commands in `OP_MSG` and legacy `OP_QUERY` framing on TCP port 27017. | Documents and authentication payloads are outside collection. |
| MQTT 3.1.1 and 5.0 | CONNECT version and presence of a password field on TCP ports 1883 and 8883. | Password values and published messages are outside collection. |
| AMQP 0-9-1 and 1.0 | Initial protocol version and AMQP, TLS, or SASL layer on TCP ports 5671 and 5672. | SASL exchanges and broker messages are outside inspection. |
| Kafka | ApiVersions requests and recognized SASL mechanism requests on TCP ports 9092 and 9093. | Authentication tokens and application records are outside inspection. |

### Optional evidence

- **QUIC filters** in the Viewer include **QUIC Drafts** for draft versions and **SMB over QUIC** for offers and endpoint-confirmed selections. Both keep the underlying TLS details.
- **Windows SMB events** are available with `--schannel`. When Windows logs SMB client connectivity event 30832, Cipherazzi records it separately from packet observations.
- **Endpoint telemetry** can add reported completion, peer verification, handshake signatures, and public certificates for TLS, QUIC, and DTLS. Available fields depend on the Schannel/CAPI2 events, Java Flight Recorder exports, or application reports collected. Applications can also report authentication and algorithms for WireGuard, IKEv2, and OpenVPN. [Endpoint telemetry](docs/EndpointTelemetry.md) and [VPN report format](Source/Collector/VpnEndpointReport.schema.json).
- **HTTP Spy** retains headers and bounded bodies for cleartext HTTP/1.x and HTTP/2. With application-exported secrets, it also decodes HTTP/1.x and HTTP/2 over supported TLS 1.2/1.3 cipher suites and HTTP/3 over QUIC v1/v2. The live TCP proxy relays HTTP/1.1. The Viewer can flag the DNS over HTTPS (DoH) media type in decoded HTTPS. [HTTP Spy setup and data handling](docs/Deployment.md#http-spy).

### Unsupported and unidentified traffic

Protocol recognition is limited to the versions, framing, and fields listed above. Examples outside coverage include IETF QUIC drafts before 27, other Google QUIC wire formats, fragmented SCTP user messages, and L2TPv3 pseudowire payloads.

For unidentified TCP or UDP traffic, `--classify-raw` can flag high-entropy samples as **Possible encryption**. Compression can produce the same signal. An application report can supply the algorithm, mode, and key size.

## Common tasks

- [Investigate connections, view certificates, and export results](docs/Viewer.md)
- [Look up cryptographic settings, status messages, and abbreviations](https://github.com/NoMoreFood/Cipherazzi/wiki)
- [Compare post-quantum readiness before and after a change](docs/Viewer.md#post-quantum-readiness-and-baselines)
- [Check traffic against a policy](docs/Viewer.md#policies-and-findings)
- [Deploy continuous capture and share results across computers](docs/Deployment.md)
- [Add handshake evidence from Windows, Java, or your application](docs/EndpointTelemetry.md)
- [Send events to syslog or Windows Event Log](docs/Publishing.md)

## Build from source

[Build, package, and verify Cipherazzi](Build/README.md).
