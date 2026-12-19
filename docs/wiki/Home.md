# Cipherazzi cryptography guide

Select a row in **Connections** and expand its details. Start with **Observed Messages**, then compare **Client Offers** with **Server Selection**. Check **Endpoint Result** and **Endpoint Peer Verification** separately.

> **Example.** You see TLS 1.3, `TLS_AES_128_GCM_SHA256`, `X25519MLKEM768` and **Not confirmed by endpoint**. The server selected AES-128-GCM and a hybrid post-quantum key exchange. You still need endpoint evidence to say how the server authenticated, whether the handshake completed or whether the application trusted its peer.

| Find a topic | What you can look up |
| --- | --- |
| [Connection fields](#reading-a-connection) | Missing values, process ownership and partial exchanges |
| [TLS handshakes](#tls-handshakes) | Versions, hello messages, SNI, ALPN, ECH, DTLS and QUIC |
| [Extensions and alerts](#tls-extensions-and-alerts) | Hexadecimal extension IDs and common TLS errors |
| [Cipher suites](#cipher-suites) | Reading a suite name, encryption modes, key sizes and hashes |
| [Key exchange](#key-exchange-and-resumption) | DH, named groups, PSKs, session tickets and early data |
| [Certificates](#certificates-and-signatures) | Keys, signatures, chains, fingerprints, OIDs and trust |
| [Signatures](#signature-algorithms) | RSA-PSS, ECDSA, EdDSA, ML-DSA and SLH-DSA |
| [Endpoint evidence](#endpoint-evidence) | Completion, peer verification and packet matching |
| [PQ groups](#post-quantum-groups) | Hybrid algorithms, group IDs and registry status |
| [PQC readiness](#readiness-and-baselines) | Percentages, unknown keys, coverage and baselines |
| [Findings](#findings-and-policies) | Warnings, policy scope, violations and missing evidence |
| [TLS policies](#tls-policy-settings) | Minimum version, approved IDs, certificate and evidence rules |
| [SSH and VPNs](#ssh-and-vpns) | Host keys, NEWKEYS, IPsec, IKE, OpenVPN and WireGuard |
| [SMB](#smb-and-rdma) | Dialects, signing, encrypted messages and SMB Direct |
| [Windows sign-in](#windows-authentication) | Kerberos, NTLM, LDAP, RPC and Remote Desktop |
| [Database logins](#databases-and-logins) | TDS, PostgreSQL, MySQL and Viewer connection security |
| [Web and capture](#web-traffic-and-capture-health) | HTTP Spy, cleartext logins, unknown traffic and capture loss |

Use **Ctrl+F** to find a label in this guide. The [Viewer guide](https://github.com/NoMoreFood/Cipherazzi/blob/main/docs/Viewer.md) covers searches, filters and exports. The [deployment guide](https://github.com/NoMoreFood/Cipherazzi/blob/main/docs/Deployment.md) covers setup and collection.

## Reading a connection

**Server / Peer** identifies the visible server name, HTTP host or destination address. In a TLS exchange the client initiates the handshake and the server responds. Either side can be local. Select a property to read its description. Use the column menu to show hidden fields.

### Why a value is missing

| Viewer label | How to read it |
| --- | --- |
| Not Observed | No value was captured or reported for this field. A late start, a missed packet or an unavailable provider can all leave this gap. |
| Not Present | A visible message omitted an item. In **Findings** this means no warning matched the available data. |
| Hidden (Encrypted) | The protocol protects this field. For TLS 1.3, check endpoint reports for the handshake signature, selected ALPN or certificates. |
| Unknown | Cipherazzi cannot determine the meaning or classification from the available information. Look for a numeric ID or the underlying report. |
| Not Applicable | This field has no role here. For example, TLS 1.3 does not negotiate the extended master secret extension. |

### Identify the right exchange

| Field | What to check |
| --- | --- |
| Collector Computer | Machine running the Collector. During replay this is the importing computer. |
| Local Process, PID, SID | A process ID identifies a running process. A security identifier identifies an account. Check the path and owner because Windows can reuse PIDs. |
| Client / Server Service Name | A Windows service associated with the local `svchost.exe` process, when identifiable. Remote processes usually have no local owner evidence. |
| Capture Session, Flow ID | Use these together to distinguish exchanges, even when addresses and ports recur. Loopback traffic stays on the same computer. |
| Connection Termination | A transport close, reset or end of observation describes the flow lifetime. Check the alert and endpoint result for a handshake error. |

Use **Partial Exchanges** to find missing negotiation messages. If you see only one hello, capture a fresh connection in both directions and check **Capture Health**. See [capture coverage](https://github.com/NoMoreFood/Cipherazzi/blob/main/docs/Coverage.md) for protocol limits.

## TLS handshakes

**Transport Layer Security (TLS)** negotiates protection between peers. **Secure Sockets Layer (SSL)** is its predecessor. Check the **Protocol** column for the version. TCP means Transmission Control Protocol. **Transport** distinguishes TCP, UDP and QUIC.

| Message or field | What it tells you |
| --- | --- |
| ClientHello (CH) | The client proposed versions, cipher suites, groups, key shares, signature schemes and extensions. An offer alone says nothing about which one the server chose. |
| ServerHello (SH) | The server selected parameters. For TLS 1.3, read the negotiated version even when **Legacy Version** says `0x0303` for compatibility. An SSL 2.0 server cipher list is still a list of choices. |
| ClientHello + ServerHello | Both hellos were visible. The **CH-SH Interval** measures the time between them. The handshake continues beyond that interval. |
| HelloRetryRequest (HRR) | The server requested another ClientHello, often with a different key share. Compare **Retry Requested Group** with the final group. |
| Retained / Unretained Hello Stages | Ordered negotiation history kept or omitted by the Collector. **Stage History Truncated** means the history limit was reached. A value of No cannot rule out packet loss. |
| SNI, ECH | Server Name Indication supplies a host name. Encrypted Client Hello can conceal the real name and offers. The outer name can differ from the real one. A GREASE placeholder can also produce an ECH indication. |
| ALPN | Application-Layer Protocol Negotiation. Offers such as `http/1.1`, `h2` (HTTP/2) and `h3` (HTTP/3) are choices. TLS 1.3 protects the selection. |

### Datagram transports

**DTLS** is Datagram TLS over UDP (User Datagram Protocol). A **HelloVerifyRequest** or cookie exchange checks return reachability. DTLS-SRTP lists protection profiles for Secure Real-time Transport Protocol media. An offer alone cannot show which profile protected a call.

**QUIC** carries TLS handshake messages over UDP. Initial packets can expose the hellos. A Retry challenges a client to try again. Source and destination connection IDs (SCID and DCID) help link paths when addresses change. A path association leaves path validation and authentication unresolved. See [TLS 1.3](https://www.rfc-editor.org/rfc/rfc9846.html) and [QUIC with TLS](https://www.rfc-editor.org/rfc/rfc9001.html).

## TLS extensions and alerts

**Client Extension IDs** and **Server Extension IDs** show the extensions visible on each side. Interpret hexadecimal values in the context of their field. For example, `0x0017` denotes extended master secret in an extension list and P-256 in a group list.

| Extension IDs | What to look for |
| --- | --- |
| `0x0000`, `0xFE0D` | Server name (SNI) and encrypted client hello (ECH). |
| `0x000A`, `0x0033` | Supported groups and key shares. A supported group can be missing from the initial key shares. |
| `0x000D`, `0x0032` | Handshake and certificate signature preferences, respectively. |
| `0x000E`, `0x0010` | DTLS media protection profiles (use_srtp) and application protocols (ALPN). |
| `0x0017`, `0xFF01` | Extended master secret and renegotiation information. |
| `0x0023`, `0x0029` | Session ticket and pre-shared key. |
| `0x002A`, `0x002B`, `0x002D` | Early data, supported versions and PSK key exchange modes. |

The [IANA extension registry](https://www.iana.org/assignments/tls-extensiontype-values/) lists additional IDs in decimal. **SCSV** means Signaling Cipher Suite Value. `TLS_FALLBACK_SCSV` and `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` carry compatibility signals in the cipher list.

### Follow a plaintext alert

Check the sender first. A **Fatal** alert ends the exchange. A **Warning** can be informational. Many alerts are encrypted, so a missing plaintext alert leaves the outcome open.

| Alert | Next check |
| --- | --- |
| `handshake_failure` | Compare versions, suites, groups and signature offers. The alert alone does not identify the mismatch. |
| `protocol_version`, `insufficient_security` | Check each peer's enabled protocol versions and security requirements. |
| `unknown_ca`, `bad_certificate` | Check the presented chain and the sender's trust settings. Also look for expired, revoked or missing certificates. |
| `unrecognized_name`, `no_application_protocol` | Compare the requested host name and ALPN list with the server configuration. |
| `close_notify` | The sender finished sending data. Check the application result separately. |

See the [TLS alert definitions](https://www.rfc-editor.org/rfc/rfc9846.html#section-6) for more diagnostic codes.

## Cipher suites

A **Cipher Suite** names a combination of algorithms. Read it together with the selected protocol version. The same AES mode can appear with different key exchanges and authentication methods.

### Two suites with the same record protection

**TLS 1.2** · `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` (`0xC02F`) uses ephemeral elliptic-curve key agreement, RSA authentication, AES with a 128-bit key in GCM mode and SHA-256 for the pseudorandom function. The group and exact signature scheme have their own fields.

**TLS 1.3** · `TLS_AES_128_GCM_SHA256` (`0x1301`) specifies record protection and the hash used in key derivation. Check **Key-Exchange Group** for the key agreement and **Endpoint Authentication** for signature evidence.

| Abbreviation | Meaning in the Viewer |
| --- | --- |
| AES, ChaCha20 | Advanced Encryption Standard is a block cipher. ChaCha20 is a stream cipher, usually paired with the Poly1305 authenticator. Camellia, ARIA and SM4 are other block ciphers. |
| GCM, CCM, CCM_8 | Galois/Counter Mode and Counter with CBC-MAC provide encryption and integrity. CCM_8 uses an eight-byte authentication tag. |
| AEAD | Authenticated Encryption with Associated Data protects confidentiality and integrity together. **Record Protection** can show AEAD even when a hash appears in the suite name. |
| CBC, MAC, HMAC | Cipher Block Chaining is an encryption mode. A Message Authentication Code checks integrity with a secret key. HMAC builds a MAC from a hash function. |
| SHA, MD5, SM3 | Hash algorithms. SHA means Secure Hash Algorithm. A trailing `_SHA` in a legacy suite means SHA-1. MD5 is Message Digest 5. |
| PRF, HKDF | A pseudorandom function derives key material in older TLS. TLS 1.3 uses the HMAC-based Extract-and-Expand Key Derivation Function and hashes the handshake transcript. |
| NULL, EXPORT | NULL encryption leaves contents readable. EXPORT marks historical suites with restricted strength. Check **Findings** for legacy selections. |

**Symmetric Key Bits** describes the cipher key. Compare keys within the same algorithm family. RSA modulus size, curve size, authentication tag length and hash output size measure different things. Look up numeric suites in the [IANA TLS registry](https://www.iana.org/assignments/tls-parameters/).

## Key exchange and resumption

**Key Exchange** describes how peers establish a shared secret. The **Key-Exchange Group** identifies the chosen mathematical parameters. **Supported Groups** lists what the client accepts. **Key Shares** lists groups for which the client already supplied exchange data.

| Term | Interpretation |
| --- | --- |
| DH, DHE, FFDHE | Diffie-Hellman key agreement. E means ephemeral, with temporary keys for the exchange. Finite-field DH uses a modulus measured by **DH Parameter Bits**. `ffdhe2048` names a 2048-bit group. |
| ECDH, ECDHE | Elliptic-curve DH and its ephemeral form. `x25519` (`0x001D`), `secp256r1` (P-256, `0x0017`) and `secp384r1` (P-384, `0x0018`) are classical groups. |
| RSA | Rivest-Shamir-Adleman. An RSA **Key Exchange** means static RSA key transport. RSA in `ECDHE_RSA` instead labels a signature used to authenticate an ephemeral exchange. |
| PSK | Pre-shared key. TLS 1.3 can select a previously issued session ticket or an external PSK. **Selected PSK Index** identifies an offered identity, starting at zero. |
| PSK only / PSK + asymmetric | `psk_ke` uses the PSK alone. `psk_dhe_ke` adds a fresh key exchange. Check the selected group before classifying that exchange. |
| Session Ticket Offered | A client offered ticket support or ticket data. Look at **Resumption Evidence** for an echoed session ID, a reported session hit or a selected PSK. |
| Early Data, 0-RTT | Zero round-trip time lets a client send data before a new handshake finishes. An offer can be accepted or rejected. Acceptance may be hidden by encryption. |

### Related extensions

**Extended Master Secret (EMS)** binds the master secret to the handshake transcript in older TLS. **Secure Renegotiation** binds a new handshake to the previous one. **Downgrade Sentinel** marks a server negotiating below a higher supported version. Compare it with the client's version offers before diagnosing a downgrade. See [EMS](https://www.rfc-editor.org/rfc/rfc7627.html) and [TLS key exchange](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.8).

## Certificates and signatures

A public X.509 certificate identifies a subject and its public key. Three different algorithms can appear for one server. Read them independently.

| Evidence | Question it answers |
| --- | --- |
| Public Key | What kind of key belongs to the subject? **Key Classification** in Certificates describes that public key. In Connections the same label describes key exchange. |
| Certificate Signature | How did the issuer sign this certificate? **Signature Classification** describes the issuer's algorithm. An RSA issuer can sign a certificate containing an elliptic-curve key. |
| Handshake Signature | How did the peer authenticate this exchange? An endpoint can report the final CertificateVerify scheme even when the packet capture shows only client offers. |

### Read a chain

**Server** and **Client** identify the presenting side. Position 1 is the leaf (end entity). Later positions can include intermediate certificate authorities (CAs). A root may be absent. **mTLS** means mutual TLS. A certificate request can get an empty client list, and presentation alone leaves acceptance unknown.

| Field | What to compare |
| --- | --- |
| Subject, Issuer, SAN | The named entity, its signer and the Subject Alternative Name entries, such as DNS (Domain Name System) names. Compare the peer name with the certificate names. |
| Serial, SHA-256 | The issuer assigns a serial number. The SHA-256 fingerprint identifies the complete certificate. Renewal normally changes this fingerprint. |
| SPKI SHA-256 | Hash of Subject Public Key Info. **Reused public key** finds different certificates sharing the same encoded public key. A renewal can explain reuse. |
| Valid From, Expires | The certificate's validity interval. **First Observed** and **Last Observed** describe this capture. Expiry filters use the current time. |
| OID | Object identifier. A dotted value such as `1.2.840.113549.1.1.1` names an algorithm, here an RSA public key. |

**Windows Certificate Viewer** evaluates trust on the viewing computer. For the original decision, look at [endpoint evidence](#endpoint-evidence). Opening and exporting require stored certificate bytes that match the fingerprint. **DER** is binary Distinguished Encoding Rules data. **PEM** (Privacy-Enhanced Mail) wraps the public certificate in Base64 text. See the [X.509 certificate profile](https://www.rfc-editor.org/rfc/rfc5280.html).

## Signature algorithms

To identify a signature, first decide where it appears. **Signature Algorithms** lists client preferences for the handshake. **Certificate Signature Algorithms** gives preferences for certificate signatures. A selection or an observed certificate tells you which algorithm appeared.

| Algorithm | How to recognize it |
| --- | --- |
| RSA PKCS #1 | Public-Key Cryptography Standards #1 defines RSA signature formats. `rsa_pkcs1_sha256` (`0x0401`) is the older v1.5 format with SHA-256. |
| RSA-PSS | Probabilistic Signature Scheme. `rsa_pss_rsae_sha256` (`0x0804`) uses a general RSA key. `rsa_pss_pss_sha256` (`0x0809`) uses a PSS key. Both make PSS signatures. |
| DSA, DSS | Digital Signature Algorithm and Digital Signature Standard. Legacy suite names can use DSS to signal DSA authentication. |
| ECDSA | Elliptic Curve Digital Signature Algorithm. `ecdsa_secp256r1_sha256` (`0x0403`) combines P-256 and SHA-256. ECDHE is the separate key agreement operation. |
| EdDSA | Edwards-curve Digital Signature Algorithm. Ed25519 (`0x0807`) and Ed448 (`0x0808`) sign messages. X25519 and X448 are used for key agreement. |
| ML-DSA | Module-Lattice-Based Digital Signature Algorithm. Cipherazzi recognizes `mldsa44`, `mldsa65` and `mldsa87` as PQ schemes (`0x0904` through `0x0906`). |
| SLH-DSA | Stateless Hash-Based Digital Signature Algorithm. The SHA2 and SHAKE families include smaller (s) and faster (f) variants. The Collector recognizes signature IDs `0x0911` through `0x091C`. |

### Match an OID to the correct policy list

**Public-Key OIDs** can include `1.2.840.10045.2.1` for an elliptic-curve public key. **Signature OIDs** can include `1.2.840.10045.4.3.2` for ECDSA with SHA-256 or `1.2.840.113549.1.1.11` for SHA-256 with RSA. ML-DSA-44, -65 and -87 use `2.16.840.1.101.3.4.3.17`, `.18` and `.19` respectively. Enter the full dotted value for each item.

For protocol IDs, see [IANA TLS parameters](https://www.iana.org/assignments/tls-parameters/). For the PQ algorithms, see [NIST digital signature standards](https://csrc.nist.gov/projects/post-quantum-cryptography/pqc-standardization).

## Endpoint evidence

**Endpoint Telemetry** shows events from an application or operating system. A reporter can describe an attempted handshake or an already established connection. Check the provider, emitting PID, local role and timestamp before comparing results.

### Completion and peer verification

| Result | Meaning |
| --- | --- |
| Not confirmed by endpoint | No matched report establishes success or failure. A visible ServerHello can still give you a selection. |
| Endpoint confirmed completion / failure | A matching report says the operation succeeded or failed. Readiness shows **Completed** or **Failed**. Completion alone leaves the trust decision open. |
| Conflicting endpoint outcomes | Reports disagree about success. Check the individual event IDs, roles and timestamps. Readiness shows **Conflicting**. |
| Reported verified / unverified | The application explicitly reported its peer verification outcome. Missing verification stays **Not reported** in policy evidence. Opposite reports give **Conflicting**. |
| Peer / Local Endpoint Signature | Peer means the other participant. For a local client, the peer signature belongs to the server. For a local server the roles reverse. |

### Packet matching

**Exact** matches use the socket, process lifetime, timing and applicable parameters. A **Unique** match can rely on provider and peer details when socket data is missing. A QUIC match needs the original destination connection ID. Application scope can identify a reporting process without establishing socket ownership.

**Awaiting** allows time for matching evidence to arrive. **Unmatched** means no suitable exchange was found. **Ambiguous** means several candidates fit. A capacity limit can also prevent association. Unmatched reports remain useful in their own right.

### Choosing a source

**Schannel** (Secure Channel) and **CAPI2** (Windows cryptographic services) supply Windows events when the application and system emit them. **JFR** means Java Flight Recorder. Trusted application reports can add completion, signatures, certificates or raw encryption details. **Endpoint Events Only** omits packet capture. Check [endpoint telemetry setup](https://github.com/NoMoreFood/Cipherazzi/blob/main/docs/EndpointTelemetry.md) if an expected field is absent.

## Post-quantum groups

**PQ** means post-quantum. **PQC** means post-quantum cryptography. Start with **Key Classification** for the selected group, then read **Group Registry Status**. The two fields answer different questions.

| Key Classification | What the Collector recognized |
| --- | --- |
| Classical | A conventional method such as X25519, P-256 or finite-field DH. A large symmetric key does not change the group classification. |
| Hybrid post-quantum | Classical and PQ components in one exchange. `X25519MLKEM768` (`0x11EC` or 4588) combines X25519 and ML-KEM-768. |
| Post-quantum | A PQ-only group, such as `MLKEM768` (`0x0201`). ML-KEM means Module-Lattice-Based Key-Encapsulation Mechanism. |
| Unknown / Not Observed | An unrecognized choice or a missing selection. Check **Group Components**, **Group Specification** and **Classification Rule Version**. |

### Group Registry Status

| Status | How to interpret it |
| --- | --- |
| Standardized | Cipherazzi recognizes these standardized hybrid groups. `0x11EB` pairs P-256 with ML-KEM-768, `0x11EC` pairs X25519 with ML-KEM-768 and `0x11ED` pairs P-384 with ML-KEM-1024. |
| Draft / Obsolete | A proposed TLS group or superseded design. An older Kyber draft group such as `0x6399` can count as hybrid and still fail the **Standardized** requirement. |
| Assigned / Deprecated | A recognized classical group with an assigned code or a legacy group marked deprecated. |
| GREASE / Private use | Generate Random Extensions And Sustain Extensibility reserves placeholders to test tolerance of unfamiliar values. Private-use IDs can have deployment-specific meanings. |
| Unknown / Not Observed / Not Applicable | No mapping, no group evidence or no named group to classify, respectively. Explicit finite-field parameters can have a size without a group ID. |

The status describes the **TLS group**. The underlying algorithm has its own standards history. Compare the recorded rules with [IANA group assignments](https://www.iana.org/assignments/tls-parameters/#tls-parameters-8), [hybrid TLS groups](https://www.rfc-editor.org/rfc/rfc10024.html) and [NIST PQC standards](https://csrc.nist.gov/projects/post-quantum-cryptography).

## Readiness and baselines

Open **PQC Readiness**, choose **Time Range** and **Group By**, then select a row. Each group of matching observations is a cohort. The percentages include unknown evidence in the denominator. TLS, DTLS and QUIC TLS contribute. Other protocol policies have separate results.

| Column | What counts |
| --- | --- |
| Count | Observations in scope, including unmatched endpoint reports. A matched report supplements its packet observation. |
| PQ Keys % | Hybrid plus PQ-only key establishment. The group registry requirement is evaluated separately in Policies. |
| Classical Keys | Count of exchanges classified as classical. |
| Unknown Keys % | All other key outcomes. **Key Gap Reasons** separates resumed sessions, PSK only, incomplete handshakes, unrecognized groups and missing observations. |
| PQ Auth % | Fully PQ server handshake authentication. **Mixed classical/PQ** means different observed classifications and counts with classical authentication. Client authentication has its own breakdown. |
| Unknown Auth % | Server authentication could not be classified, including missing signatures and PSK selection without signature evidence. |
| PQ Chain Signatures % | All observed signatures in the presented server chain classified as PQ. Certificate public keys have a separate breakdown. |
| Complete % | Endpoint-confirmed successes. Failures, conflicting reports and unconfirmed exchanges remain in the total. |

> **Example.** Of 100 observations, 60 have hybrid keys, 15 have classical keys and 25 lack key evidence. **PQ Keys** is 60% and **Unknown Keys** is 25%. If 20 more reports confirm completion, the completion figure can change while the key mix stays the same.

### Compare a baseline

Use **Capture Baseline** before a change and **Load Baseline** afterward. Match the scope, time-window length and classification rules. **Min. Samples** defaults to five in each period. New, missing and undersampled groups are flagged separately.

Look for newly observed classical choices, a fall of at least five percentage points in PQ key selection, a rise of ten in unknown server authentication or a rise of five in failures. Compare **Capture Coverage** first. It reports whole capture sessions per computer, even when a search narrows the rows.

## Findings and policies

**Findings** in Connections are built-in warnings about observed settings and behavior. The **Policies** view evaluates requirements you choose. Both describe captured traffic. Editing a rule leaves the application's live security settings unchanged.

### What triggers a finding

| Warning area | What to inspect |
| --- | --- |
| Protocol, DH and EMS | The Viewer configuration defaults to `minimumTls="771"` (TLS 1.2), `minimumDhBits="2048"` for finite-field DH and `warnMissingEms="true"` for a visibly absent TLS 1.2 EMS selection. |
| Legacy or null encryption | Check for NULL, RC2, RC4, IDEA (International Data Encryption Algorithm), DES (Data Encryption Standard), export variants or Triple DES (3DES). An offer alone does not trigger this warning. |
| Key exchange and authentication | Static RSA, anonymous authentication, TLS compression, older SSH choices, DES or RC4 Kerberos encryption, NTLMv1 or LM responses. |
| Session protection | Look for SMB1, Standard RDP Security, unsigned LDAP, login-only or unencrypted TDS, and logins or authentication tokens sent in cleartext. |
| Plaintext fatal alert | Inspect **Alert Sender**, **Alert Observed** and the [alert name](#tls-extensions-and-alerts). Check the sending peer's logs for the same time. |

### Assess an application

In **Policies**, choose **Add Policy**, set **Protocol** and scope by **Computer**, **Process** or **Server Name**. Use `*` for any sequence and `?` for one character. Matching ignores case. Process accepts a file name or full path. **Process Role** selects Client, Server or Either. Server matching uses visible SNI or the destination address, so an ECH outer name can affect it.

Choose **Apply Policies**. Every enabled rule in scope applies. **Applicable** counts matches. Check **Evidence Examples** for the reasons behind a result.

| Result | How to act |
| --- | --- |
| Pass | All applicable requirements were met. Check which requirements the policy actually enabled. |
| Violation | Evidence contradicts at least one requirement. This takes precedence even if another requirement lacks evidence. |
| Insufficient evidence | A required fact is missing or unreadable. Counted in **Unknown**. Check the capture source and endpoint reports before changing the policy. |

## TLS policy settings

The supplied **PQC Migration** policy covers TLS, DTLS and TLS over QUIC. It requires TLS 1.2 or later, PQ key establishment with a standardized group, and endpoint completion. The other authentication and certificate checks are opt-in.

| Setting | What the rule requires |
| --- | --- |
| Minimum TLS | Select the minimum protocol version. Configuration values 768 through 772 mean SSL 3.0, TLS 1.0, 1.1, 1.2 and 1.3 in order. QUIC implies at least TLS 1.3. |
| Require PQ Keys | Accepts hybrid and PQ-only key exchange. A classical choice violates the rule. PSK only leaves the original key exchange undetermined. |
| Standardized | Checks the status when a PQ group was selected. Enable **Require PQ Keys** too if classical choices must fail. |
| Group IDs | Allowed selected groups. For example, `0x11EC, 0x11ED` allows two hybrid combinations. |
| PQ Server Signature / PQ Client Signature | Requires fully PQ handshake authentication for the chosen side. Use the client rule where the application authenticates clients with signatures. |
| Server / Client Signature IDs | Every observed handshake scheme for that side must be on its list. Missing selection evidence remains unknown. |
| Certificate Role, Require Evidence | Require presented certificates for Server, Client or Both. Both requires evidence for each side. |
| PQ Chain Signatures | Every observed certificate signature in the chosen role must be PQ. |
| Public-Key OIDs, Signature OIDs | Check each presented certificate's subject key or issuer signature algorithm. Any certificate rule requires evidence in the chosen role. |
| Confirm Completion, Verify Peer | Require a reported success or verified peer, respectively. Missing results give insufficient evidence. Explicit failures and conflicting results violate the corresponding rule. |

### Enter identifiers in the right field

Separate entries with commas. An empty list leaves that restriction off. Group and signature IDs take decimal or `0x` hexadecimal. For example, `0x0403` means ECDSA with P-256 and SHA-256 and `0x0804` means RSA-PSS with an RSA encryption key type and SHA-256. Certificate fields use dotted OIDs. See the [TLS signature scheme registry](https://www.iana.org/assignments/tls-parameters/#tls-signaturescheme).

## SSH and VPNs

### Secure Shell (SSH)

**SSH identification** records a version banner. **SSH algorithm offers** come from KEXINIT (key exchange initialization). Cipherazzi infers the initial **SSH algorithm selection** from both lists and TCP client/server roles. **SSH has no common algorithm** identifies a category without overlap.

| Field or policy | Meaning |
| --- | --- |
| Key Exchanges | Look for DH, elliptic-curve or hybrid names such as `mlkem768x25519-sha256`. The Viewer flags `diffie-hellman-group1-sha1` as legacy. |
| Host Keys | The negotiated host authentication algorithm. `ssh-rsa` and `ssh-dss` are legacy signature choices. Compare the exchange signature with the stored key type. |
| Ciphers, MACs | Check both client-to-server (C2S) and server-to-client (S2C) directions. Use `implicit-aead` in a MAC list for OpenSSH GCM or ChaCha20-Poly1305. |
| Min. Key Bits, Fingerprints | Minimum host-key size and allowed SHA-256 fingerprints. Use 64 hexadecimal digits per fingerprint. An OpenSSH certificate can also show principals, validity and a CA fingerprint. |

**SSH NEWKEYS observed** means both peers signaled the switch to new keys. Host trust, user authentication and later rekeying remain outside this evidence. See [SSH transport](https://www.rfc-editor.org/rfc/rfc4253.html).

### Virtual private networks (VPNs)

**WireGuard** initiation, response and cookie reply identify handshake messages. Curve25519, ChaCha20-Poly1305 and BLAKE2s are fixed protocol choices.

**IKE** (Internet Key Exchange) negotiates security associations (SAs). Separate SA offers from selection. IKEv1 can also show protected exchanges or Quick Mode. [IKEv2 SA_INIT](https://www.rfc-editor.org/rfc/rfc7296.html#section-1.2) precedes encrypted authentication. IP Security (IPsec) ESP (Encapsulating Security Payload) and AH (Authentication Header) expose a Security Parameters Index (SPI). Live Windows SA data can supply algorithms. IKEv2 policies check the visible SA selection.

**OpenVPN** control TLS has its own **Minimum TLS** and **Ciphers**. VPN **Ciphers**, **Key Exchanges** and **Min. Key Bits** concern the VPN selection, including OpenVPN's separate data channel. **Authenticated** needs verified evidence. A visible response alone leaves it unresolved.

## SMB and RDMA

**Server Message Block (SMB)** negotiates a dialect, security capabilities and authentication. A file server can support encryption even when a particular capture contains no encrypted messages.

### What did the peers use?

| Observation | What it establishes |
| --- | --- |
| SMB negotiation | The dialect and capabilities offered or selected. SMB1 can report a dialect index, response format and signing settings. A rejected list leaves no selected dialect. |
| SMB authentication | SESSION_SETUP tokens, reported status and guest or anonymous flags. A request for more processing can be one step of a multi-message exchange. |
| SMB signed message | A message carried the signed flag. Cipherazzi does not verify the signature. |
| SMB encrypted message | An encrypted transform was observed. **SMB compressed message** means compression, which by itself says nothing about encryption. |
| SMB pipe RPC bind | The client proposed a remote procedure call binding through a named pipe. Check the requested authentication service and protection level. |

### SMB policy settings

**Min. Dialect** uses decimal IDs. Choose 514 for SMB 2.0.2, 528 for 2.1, 768 for 3.0, 770 for 3.0.2 or 785 for 3.1.1. Zero leaves the minimum off.

**Signing Req.** checks the server's requirement. **Signed Frames** needs a signed message flag. **Encryption** needs encrypted framing. Missing frames give insufficient evidence even if the negotiation advertises support.

**Encryption IDs** for SMB 3.1.1 include 1 for AES-128-CCM, 2 for AES-128-GCM, 3 for AES-256-CCM and 4 for AES-256-GCM. **Signing IDs** include 0 for HMAC-SHA256, 1 for AES-CMAC and 2 for AES-GMAC. CMAC and GMAC are cipher-based and Galois message authentication codes. See [SMB signing IDs](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/cb9b5d66-b6be-4d18-aa66-8784a871cc10) and [SMB security](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security).

### SMB Direct

Remote Direct Memory Access (RDMA) transports include iWARP over TCP and RDMA over Converged Ethernet (RoCE). Transport negotiation records limits. **SMB RDMA signed payload** refers to a read or write transform. Examine SMB message signing separately.

## Windows authentication

**SSPI** is the Windows Security Support Provider Interface. It carries authentication tokens for services such as SMB, HTTP and SQL Server. Token fields describe one part of a sign-in. Check the server response and session protection separately.

### Kerberos and NTLM

| Label | What it means |
| --- | --- |
| KDC, AS, TGS | The Key Distribution Center handles Authentication Service and Ticket-Granting Service exchanges. An AS request typically seeks a ticket-granting ticket (TGT). A TGS request usually seeks a service ticket. |
| REQ, REP, AP | Request, reply and application exchange. An AP-REQ carries a ticket and authenticator. Check their encryption types separately. A service principal identifies the intended service. |
| PA-DATA, ETYPE | Pre-authentication data and encryption type. `KDC_ERR_PREAUTH_REQUIRED` can be a normal challenge. `PREAUTH_FAILED` signals failure. `ETYPE_NOSUPP` indicates no supported encryption type for the request. |
| AES, CTS, RC4 | In `aes256-cts-hmac-sha1-96`, AES has a 256-bit key, CTS means ciphertext stealing and the HMAC is truncated to 96 bits. Look for RC4 or DES in actual ticket and reply fields as well as the offer list. |
| SPNEGO, MIC | Simple and Protected GSS-API Negotiation Mechanism chooses among authentication mechanisms. A Message Integrity Code field indicates an integrity check was included. |
| NTLM, LM | NT LAN Manager and LAN Manager. Compare NEGOTIATE, CHALLENGE and AUTHENTICATE. The response format distinguishes NTLMv1 and NTLMv2. Channel binding ties authentication to an underlying secure channel. |

### LDAP, RPC and Remote Desktop

**LDAP** (Lightweight Directory Access Protocol) can upgrade with StartTLS. **SASL** means Simple Authentication and Security Layer. Outside TLS, the **SASL Protection** policy checks the message after an accepted bind. **Signed** protects integrity, **Sealed** adds confidentiality, **None** indicates unprotected traffic.

**DCE/RPC** (Distributed Computing Environment Remote Procedure Call) bind levels include Connect, Call, Packet, Packet integrity and Packet privacy. Packet integrity requests tamper detection. Packet privacy also requests encryption. A bind request leaves acceptance open.

**RDP** (Remote Desktop Protocol) can select Standard security, TLS or CredSSP (Credential Security Support Provider). HYBRID and HYBRID_EX refer to CredSSP, with early authorization for EX. Check the failure code when negotiation stops.

## Databases and logins

### What happened on the captured connection?

SQL Server uses **TDS** (Tabular Data Stream). Expand **TDS PRELOGIN** on both sides, even when the row is labeled TLS. Each peer can report **Available, off**, **Available, on**, **Not supported** or **Required**. Cipherazzi resolves the outcome when both settings and roles are known.

| TDS result | Interpretation |
| --- | --- |
| Entire session | Both support encryption and at least one side requests or requires it. Check endpoint evidence for completion. |
| Login only | Both support encryption with the setting off. Encryption covers only the login. Subsequent session traffic is unencrypted. |
| None | A peer lacks encryption support and neither demands it. Even the login lacks TLS protection. |
| Incompatible settings | One peer requests encryption and the other reports no support. Inspect connection errors. |
| Unencrypted TDS login observed | The Collector saw a LOGIN7 packet outside TLS. This is direct evidence about the login message itself. |

**MARS** means Multiple Active Result Sets. A federated authentication option concerns the sign-in method. Neither field describes the encryption level.

For **PostgreSQL**, compare TLS and GSS (Generic Security Services) encryption requests with their responses. **SCRAM** means Salted Challenge Response Authentication Mechanism. For **MySQL**, compare server support, the client's TLS request and the selected authentication plugin. A visible **Accepted** or **Rejected** result describes the server reply. A plaintext-password finding indicates a password crossed an unencrypted connection.

### Secure the Viewer's own database connection

In **Connect**, **Require Encrypted Connection** starts enabled for a new server connection. Clearing it makes SQL Server encryption optional and disables TLS for a new PostgreSQL connection. **Trust Server Certificate** skips validation while requiring encryption. Leave it clear to check the server's identity.

**Windows Authentication** uses the current Windows account with SQL Server. Saved connections are encrypted for your Windows account on this computer. These choices affect the Viewer connection only.

The [Publisher](https://github.com/NoMoreFood/Cipherazzi/blob/main/docs/Publishing.md) has separate syslog TLS settings. A CA file supplies trust for the receiver. A client certificate enables mutual authentication. Plain TCP syslog sends the metadata without transport encryption.

## Web traffic and capture health

**Monitor HTTP Metadata** records visible Hypertext Transfer Protocol details such as method, host and response status. A CONNECT tunnel can carry a separate TLS exchange. **HTTP authentication** can be a challenge or a client response. Check the direction before concluding that Basic, NTLM or Negotiate credentials were sent.

### HTTP Spy

**Decode Web Traffic (HTTP Spy)** retains messages in a separate local store. A compatible application's TLS **Key Log** supports passive decoding, including HTTP/2 and HTTP/3 over QUIC. With no key log, live capture uses a local proxy and temporary trusted root. This changes the TLS path, supports HTTP/1.1 and can affect certificate pinning or client certificates. Replay without secrets reads cleartext HTTP only.

| State or setting | What to check |
| --- | --- |
| Complete / No response | A complete exchange can still have an HTTP error status such as 403. No response means the request has no recorded reply yet. |
| Partial / Hidden (Encrypted) | Some exchange data was missing, or traffic stayed encrypted. Read the message note. A retained body can be limited even for a complete exchange. |
| Body Limit (KB) | Defaults to 64 per body. Zero keeps headers only. Decoded storage has separate age and size limits. |
| Keep Cookies and Credentials | Sensitive headers are masked by default. Enabling this retains their values. Protect key logs, bodies and HTTP Archive (HAR) exports as sensitive data. |

### When results look incomplete

**Classify Unknown Traffic** can flag **Possible encryption** for high-entropy samples of at least 4,096 bytes. Compression and random data can look similar. Look for a raw endpoint report to identify the algorithm, mode and key size.

In **Capture Health**, check **Source** and the latest heartbeat. Capture losses occur before the packet queue. Packet and database queue losses occur later. Truncation, malformed input, flow limits and reassembly limits can leave partial handshakes. Process and telemetry errors can leave gaps even when packets arrived.

For cleartext login findings, check SMTP (Simple Mail Transfer Protocol), IMAP (Internet Message Access Protocol), POP3 (Post Office Protocol 3) or FTP (File Transfer Protocol) for a login before a TLS upgrade. Ordinary metadata omits passwords. See [HTTP Spy and retention](https://github.com/NoMoreFood/Cipherazzi/blob/main/docs/Deployment.md#http-spy).
