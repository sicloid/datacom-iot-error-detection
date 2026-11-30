# Data Transmission, Error Detection, and Packet Analysis with Wireshark in IoT Sensor Networks

**Course:** Data Communications  
**Implementation Stack:** Python 3 Socket Programming (TCP), Wireshark  
**Submission Deadline:** December 13, 2026  

---

## Table of Contents

1. [Project Objective and Assigned Scenario](#1-project-objective-and-assigned-scenario)
2. [System Architecture](#2-system-architecture)
3. [Implementation](#3-implementation)
4. [Error Injection and Error Detection Methods](#4-error-injection-and-error-detection-methods)
5. [Wireshark Analysis](#5-wireshark-analysis)
6. [Test Results](#6-test-results)
7. [Conclusion and Evaluation](#7-conclusion-and-evaluation)

---

## 1. Project Objective and Assigned Scenario

### 1.1 Project Objective

Modern Internet of Things (IoT) deployments rely on distributed sensor nodes that continuously measure physical environmental parameters—such as temperature, relative humidity, air quality index, and barometric pressure—and transmit telemetry through edge gateways to a central monitoring platform. Although Transport Layer protocols such as TCP guarantee reliable single-hop delivery between endpoints via sequence numbers, acknowledgments, and transport checksums, data corruption can still occur at intermediate gateways, in application buffers, or across heterogeneous network segments where payloads are re-encapsulated.

The objective of this project is to design, implement, and empirically evaluate a three-component IoT communication system (`Client 1 -> Server -> Client 2`) using Python TCP Socket Programming that:

1. Generates realistic IoT sensor telemetry and appends application-layer error detection control codes at the sender (**Client 1**).
2. Simulates noisy channel and gateway corruption by injecting controlled errors exclusively into the telemetry `DATA` field while preserving the original control codes at the gateway (**Server**).
3. Verifies data integrity at the monitoring center (**Client 2**) using three distinct error detection algorithms—including separate single-bit error detection and correction reporting for Hamming Code—and compares their effectiveness.
4. Captures and analyzes live TCP traffic across both network hops using **Wireshark**, inspecting the Three-Way Handshake, TCP header fields, acknowledgment mechanism, and application-layer payload corruption.

### 1.2 Assigned Scenario

In accordance with the project's scenario-based methodology, our group was assigned the following **3 Error Detection Algorithms** and **3 Error Injection Methods** (plus the mandatory **No Error** baseline):

| Category | Assigned Methods | Role in System |
| :--- | :--- | :--- |
| **Error Detection Algorithms** | 1. **Parity Bit (Even)**<br>2. **2D Parity ($N \times 8$ Bit Matrix)**<br>3. **Hamming Code $(7,4)$** *(detection & single-bit correction)* | Computed at **Client 1** (sender) and recalculated/verified at **Client 2** (receiver). |
| **Error Injection Methods** | 0. **No Error (`NONE`)** *(baseline)*<br>1. **Bit Flip (`BIT_FLIP`)**<br>2. **Character Substitution (`CHAR_SUB`)**<br>3. **Character Insertion (`CHAR_INS`)** | Applied selectively to the `DATA` field at **Server** (IoT Gateway) without altering `CONTROL_INFORMATION`. |

---

## 2. System Architecture

### 2.1 Component Responsibilities

The system is structured as three independent Python processes communicating over IPv4 TCP (`AF_INET`, `SOCK_STREAM`) on the loopback interface (`127.0.0.1`):

1. **Client 1 — IoT Sensor Node (`client1.py`)**
   - Generates random IoT telemetry (e.g., `TEMP=28.5;HUM=65;AIR=42;PRES=1013.2`), accepts custom user input, or sends the standard reference payload.
   - Computes control information for all three assigned algorithms (`PARITY`, `2DPARITY`, `HAMMING`) and displays a detailed sender-side calculation breakdown.
   - Assembles a single combined, newline-framed packet and transmits it to the Server over a **fresh TCP connection** to `127.0.0.1:5000`.

2. **Server — IoT Gateway & Data Corruptor (`server.py`)**
   - Listens on `127.0.0.1:5000`, accepts incoming TCP connections from Client 1, reads one newline-delimited frame, and parses `SENSOR_ID`, `DATA`, and `CONTROL_INFORMATION`.
   - Applies the selected error injection mode (`NONE`, `BIT_FLIP`, `CHAR_SUB`, or `CHAR_INS`) strictly to `DATA`, leaving `PARITY`, `2DPARITY`, and `HAMMING` untouched.
   - Logs the exact transformation (original vs. corrupted payload, affected byte/bit indices, binary before/after) and forwards the reassembled packet to Client 2 over a **separate, fresh TCP connection** to `127.0.0.1:5001`.

3. **Client 2 — IoT Monitoring Center (`client2.py`)**
   - Listens on `127.0.0.1:5001`, receives forwarded packets from the Server, and parses the telemetry and transmitted control codes.
   - Independently recalculates all three error detection codes from the received `DATA` and compares them against the transmitted values.
   - Prints a per-method verification breakdown, a formatted comparison table (`DATA OK` vs. `DATA CORRUPTED` / `ERROR DETECTED`), a dedicated **Hamming Code (7,4) Detection & Correction Report** box, and a cumulative **Session History Summary** upon exit.

### 2.2 Communication Topology

```mermaid
flowchart LR
    C1["Client 1: IoT Sensor Node<br/>(client1.py)<br/>Computes PARITY, 2DPARITY, HAMMING"]
    S["Server: IoT Gateway & Corruptor<br/>(server.py)<br/>Listen 127.0.0.1:5000<br/>Injects NONE / BIT_FLIP / CHAR_SUB / CHAR_INS"]
    C2["Client 2: IoT Monitoring Center<br/>(client2.py)<br/>Listen 127.0.0.1:5001<br/>Verifies & Corrects (Hamming)"]

    C1 -- "TCP Connection #1<br/>127.0.0.1:ephemeral -> :5000<br/>Clean Packet (176 B)" --> S
    S -- "TCP Connection #2<br/>127.0.0.1:ephemeral -> :5001<br/>Corrupted DATA + Unmodified Controls" --> C2
```

```text
+---------------------------+        TCP Hop 1 (:5000)        +---------------------------+        TCP Hop 2 (:5001)        +---------------------------+
|  Client 1 (Sensor Node)   | ------------------------------->|  Server (IoT Gateway)     | ------------------------------->| Client 2 (Monitoring Ctr) |
|  client1.py               |  SYN -> SYN-ACK -> ACK          |  server.py                |  SYN -> SYN-ACK -> ACK          | client2.py                |
|  - Generate telemetry     |  PSH,ACK (Clean Packet + \n)    |  - Parse SENSOR_ID|DATA   |  PSH,ACK (Corrupted DATA + \n)  | - Parse packet            |
|  - Compute 3 controls     |  ACK -> FIN,ACK                 |  - Corrupt DATA ONLY      |  ACK -> FIN,ACK                 | - Recompute 3 controls    |
|  - Send combined packet   |                                 |  - Keep controls intact   |                                 | - Compare & Hamming fix   |
+---------------------------+                                 +---------------------------+                                 +---------------------------+
```

### 2.3 Combined Packet Format and TCP Stream Framing

Because TCP is a **byte-stream** protocol with no built-in message boundaries, application-layer framing is required. Our protocol uses **newline (`\n`, `0x0A`) framing** with `latin-1` 1-to-1 byte encoding so every byte value `0x00..0xFF` maps deterministically without UTF-8 multi-byte expansion.

All three control codes are transmitted in a **single combined packet** so that the exact same injected error is evaluated simultaneously by all three algorithms:

```text
SENSOR_ID|DATA|PARITY:<bit>;2DPARITY:<row_bits>_<col_bits>;HAMMING:<num_nibbles>:<parity_hex>\n
```

For the standard 35-byte telemetry string `TEMP=28.5;HUM=65;AIR=42;PRES=1013.2`, the exact 176-byte wire frame is:

```text
IOT-NODE-01|TEMP=28.5;HUM=65;AIR=42;PRES=1013.2|PARITY:0;2DPARITY:11001110010001001011111101101101001_00100010;HAMMING:70:56AB109239988A2B92B249A28AFA539258E2413A949278279188C\n
```

To guarantee safe parsing even if `DATA` ever contains delimiter characters, `parse_packet()` splits from the left once (`split("|", 1)`) for `SENSOR_ID` and from the right once (`rsplit("|", 1)`) for `CONTROL_INFORMATION`. Additionally, `error_injection.py` explicitly excludes framing bytes (`\x00`, `\n`, `\r`, `|`) from generated corruptions.

---

## 3. Implementation

### 3.1 Project Structure and Modularity

All shared logic is factored into `common/` while the three network nodes remain standalone executable scripts:

- `common/protocol.py` — Constants (`DEFAULT_HOST = "127.0.0.1"`, `SERVER_PORT = 5000`, `CLIENT2_PORT = 5001`), telemetry generator, `build_packet()`, `parse_packet()`, `send_packet()`, and `recv_packet()`.
- `common/error_detection.py` — `compute_parity()` / `verify_parity()`, `compute_2d_parity()` / `verify_2d_parity()`, `compute_hamming()` / `verify_hamming()`, and combined wrappers `compute_all()` / `verify_all()`.
- `common/error_injection.py` — `inject_none()`, `inject_bit_flip()`, `inject_char_substitution()`, `inject_char_insertion()`, and `inject_error()`.
- `client1.py`, `server.py`, `client2.py` — Standalone TCP programs supporting both interactive menus and non-interactive CLI flags.
- `run_demo.py` — Spawns all three programs as real, separate OS subprocesses over localhost TCP and prints the end-to-end comparison table.
- `tests/test_algorithms.py` and `tests/test_integration.py` — 36 automated unit and integration tests including a 200-trial statistical benchmark.

### 3.2 Key Socket Programming & Framing Code

**TCP Newline-Delimited Transport (`common/protocol.py`):**  
Reading byte-by-byte until `\n` guarantees that consecutive packets on a TCP stream never over-read into the next frame, while enforcing a `max_bytes` bound against memory exhaustion:

```python
def send_packet(sock: socket.socket, packet_str: str) -> None:
    """Send a newline-framed packet over a TCP socket using latin-1."""
    if not packet_str.endswith("\n"):
        packet_str = packet_str + "\n"
    payload = packet_str.encode("latin-1")
    sock.sendall(payload)


def recv_packet(sock: socket.socket, max_bytes: int = 65536) -> str:
    """Receive one '\n'-terminated packet from a TCP socket."""
    buf = bytearray()
    while True:
        chunk = sock.recv(1)
        if not chunk:
            raise ConnectionError("Connection closed before packet delimiter '\\n'.")
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise ValueError(f"Incoming packet exceeds maximum size ({max_bytes} bytes).")
        if chunk == b"\n":
            return buf.decode("latin-1").rstrip("\r\n")
```

**Client 1 Fresh-Connection Transmission (`client1.py`):**

```python
def send_sensor_reading(host: str, port: int, sensor_id: str, data: str, ...) -> tuple[str, dict[str, str]]:
    controls, meta = compute_all(data)
    packet = build_packet(sensor_id, data, controls)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        send_packet(sock, packet)
    return packet, controls
```

**Server Gateway Receive, Corrupt, and Forward Loop (`server.py`):**

```python
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv_sock:
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind((listen_host, listen_port))
    srv_sock.listen(16)
    ...
    conn, peer = srv_sock.accept()
    with conn:
        raw_line = recv_packet(conn)
        sensor_id, original_data, controls = parse_packet(raw_line)

    corrupted_data, info = inject_error(original_data, chosen_mode, seed=pkt_seed)
    forwarded_packet = build_packet(sensor_id, corrupted_data, controls)

    with socket.create_connection((client2_host, client2_port), timeout=10.0) as c2_sock:
        send_packet(c2_sock, forwarded_packet)
```

**Client 2 Receiver Verification (`client2.py`):**

```python
conn, peer = srv_sock.accept()
with conn:
    raw_line = recv_packet(conn)
    sensor_id, data, controls = parse_packet(raw_line)

results = verify_all(data, controls)
print_verification_report(packet_num, peer, sensor_id, data, results)
```

---

## 4. Error Injection and Error Detection Methods

### 4.1 Server-Side Error Injection Methods (`common/error_injection.py`)

1. **No Error (`NONE`):** Returns `data` completely unchanged (`bits_changed = 0`). Serves as the correctness baseline where all three algorithms must return `DATA OK`.
2. **Bit Flip (`BIT_FLIP`):** Selects a safe candidate `(byte_index, bit_position)` with `bit_position` $\in \{0, \dots, 6\}$ (preserving 7-bit ASCII and avoiding framing bytes `\x00`, `\n`, `\r`, `|`), and toggles exactly one bit via `orig_byte ^ (1 << bit_position)`.
3. **Character Substitution (`CHAR_SUB`):** Picks a random index $i \in [0, N-1]$ and replaces `data[i]` with a different printable ASCII character in range `33..126` (excluding `|`). Depending on the two ASCII codes, this flips between $1$ and $7$ bits within that single byte.
4. **Character Insertion (`CHAR_INS`):** Picks a random index $i \in [0, N]$ and inserts a random printable ASCII character (`33..126`, excluding `|`), increasing the payload length from $N$ bytes to $N+1$ bytes and shifting all subsequent bytes right by one position.

---

### 4.2 Algorithm 1: Parity Bit (Even)

#### Mathematical Definition
Given an $N$-byte message $B = (b_0, b_1, \dots, b_{N-1})$ where each byte has 8 bits $b_{i,7}\dots b_{i,0}$, the total number of `1`-bits is:

$$W(B) = \sum_{i=0}^{N-1} \sum_{j=0}^{7} b_{i,j}$$

- **Sender (Client 1):** Computes the even-parity bit $P_{\text{tx}} = W(B) \bmod 2 \in \{0, 1\}$, ensuring $W(B) + P_{\text{tx}}$ is even.
- **Receiver (Client 2):** Recomputes $P_{\text{rx}} = W(B') \bmod 2$ over the received payload $B'$.
  - If $P_{\text{rx}} = P_{\text{tx}} \implies$ `DATA OK`
  - If $P_{\text{rx}} \neq P_{\text{tx}} \implies$ `DATA CORRUPTED`

#### Worked Numerical Example (Real Demo Telemetry)
- **Sender:** For `TEMP=28.5;HUM=65;AIR=42;PRES=1013.2` (35 bytes = 280 bits), counting all `1`-bits yields $W = 124$. Since $124 \bmod 2 = 0$, Client 1 transmits `PARITY:0`.
- **Receiver (`BIT_FLIP`, `'E' -> 'M'`):** Byte 1 changes from `01000101` (three `1`s) to `01001101` (four `1`s). Now $W' = 125 \implies P_{\text{rx}} = 125 \bmod 2 = 1 \neq 0 \implies$ **`DATA CORRUPTED`**.
- **Receiver (`CHAR_SUB`, `'E' -> 'd'`):** Byte 26 changes from `01000101` (three `1`s) to `01100100` (three `1`s) — 2 bits flipped ($+1$ and $-1$). Thus $W' = 124 \implies P_{\text{rx}} = 0 = P_{\text{tx}} \implies$ **`DATA OK` (Missed due to even-bit cancellation)**.

---

### 4.3 Algorithm 2: 2D Parity ($N \times 8$ Bit Matrix)

#### Mathematical Definition
The $N$-byte message is arranged into an $N \times 8$ binary matrix $M$ where row $i \in \{0, \dots, N-1\}$ holds the 8 bits of byte $i$ from MSB ($c=0$, $b_7$) to LSB ($c=7$, $b_0$):

- **Sender (Client 1):**
  - Row even-parity vector ($N$ bits):
    $$R_i = \left(\sum_{c=0}^{7} M_{i,c}\right) \bmod 2 \quad \text{for } i = 0, \dots, N-1$$
  - Column even-parity vector ($8$ bits):
    $$C_c = \left(\sum_{i=0}^{N-1} M_{i,c}\right) \bmod 2 \quad \text{for } c = 0, \dots, 7$$
  - Transmitted control format: `2DPARITY:<R_0...R_{N-1}>_<C_0...C_7>`.
- **Receiver (Client 2):**
  1. First checks length/dimension consistency: if $|R_{\text{tx}}| \neq N'$, immediately flags `DATA CORRUPTED` (matrix row count / frame length mismatch).
  2. Otherwise recomputes $R'$ and $C'$, identifying mismatched rows $\mathcal{R} = \{i : R_i \neq R'_i\}$ and mismatched columns $\mathcal{C} = \{c : C_c \neq C'_c\}$. If $\mathcal{R} \cup \mathcal{C} \neq \emptyset \implies$ `DATA CORRUPTED`, else `DATA OK`.

#### Worked Numerical Example (2-Byte Prefix `"TE"` + Demo Cases)
Consider the first two bytes `"TE"` of our telemetry payload:

| Row ($i$) | Char | $c=0\;(b_7)$ | $c=1\;(b_6)$ | $c=2\;(b_5)$ | $c=3\;(b_4)$ | $c=4\;(b_3)$ | $c=5\;(b_2)$ | $c=6\;(b_1)$ | $c=7\;(b_0)$ | Row Parity $R_i$ |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **0** | `'T'` (`0x54`) | 0 | 1 | 0 | 1 | 0 | 1 | 0 | 0 | **1** (3 ones) |
| **1** | `'E'` (`0x45`) | 0 | 1 | 0 | 0 | 0 | 1 | 0 | 1 | **1** (3 ones) |
| **Col Parity $C_c$** | — | **0** | **0** | **0** | **1** | **0** | **0** | **0** | **1** | `11_00010001` |

- **Under `BIT_FLIP` (byte 1, bit 3 flipped: `'E'` `01000101` $\rightarrow$ `'M'` `01001101`):**
  - Entry $M_{1,4}$ flips $0 \rightarrow 1$.
  - $R'_1$ becomes `0` ($\neq 1$) and $C'_4$ becomes `1` ($\neq 0$).
  - Receiver pinpoints exact error coordinates: **row `[1]`, column `[4]`** $\implies$ **`DATA CORRUPTED`**.
- **Under `CHAR_SUB` (byte 26: `'E'` `01000101` $\rightarrow$ `'d'` `01100100`):**
  - Two bits flip inside row 26 ($c=2$ and $c=7$). Row 26 parity cancels out ($\mathcal{R} = \emptyset$), **but columns `[2, 7]` both fail** ($\mathcal{C} = \{2, 7\}$) $\implies$ **`DATA CORRUPTED`**.
- **Under `CHAR_INS` (inserting `'V'`):**
  - Matrix grows from $35 \times 8$ to $36 \times 8$ ($|R_{\text{tx}}| = 35 \neq 36$) $\implies$ **`DATA CORRUPTED` (Matrix row count / length mismatch)**.

---

### 4.4 Algorithm 3: Hamming Code $(7,4)$ — Detection and Single-Bit Correction

#### Mathematical Definition
Each 8-bit byte is split into two 4-bit nibbles: **high nibble** `(byte >> 4) & 0x0F` and **low nibble** `byte & 0x0F`. For each 4-bit data nibble $(d_1, d_2, d_3, d_4)$, the standard 7-bit Hamming(7,4) codeword places parity bits at power-of-two positions $(1, 2, 4)$ and data bits at $(3, 5, 6, 7)$:

$$\text{Codeword positions } [1, 2, 3, 4, 5, 6, 7] = [p_1,\; p_2,\; d_1,\; p_3,\; d_2,\; d_3,\; d_4]$$

- **Sender (Client 1):** Computes the 3 even-parity bits per nibble:
  $$p_1 = d_1 \oplus d_2 \oplus d_4$$
  $$p_2 = d_1 \oplus d_3 \oplus d_4$$
  $$p_3 = d_2 \oplus d_3 \oplus d_4$$
  Only the nibble count ($2N$) and the packed 3-bit parity triplets (encoded as uppercase hex) are transmitted in `HAMMING:<2N>:<parity_hex>` — never the raw data bits.

- **Receiver (Client 2):**
  1. **Length Check:** Compares transmitted nibble count $2N$ against received nibble count $2N'$. If $2N \neq 2N'$, immediately reports `status = ERROR DETECTED` and `correction_status = NOT POSSIBLE (Length/Frame Mismatch)`.
  2. **Syndrome Calculation:** For each received nibble $(d'_1, d'_2, d'_3, d'_4)$ paired with its transmitted parity triplet $(p_1, p_2, p_3)$, computes the 3-bit syndrome:
     $$s_1 = p_1 \oplus d'_1 \oplus d'_2 \oplus d'_4, \qquad s_2 = p_2 \oplus d'_1 \oplus d'_3 \oplus d'_4, \qquad s_3 = p_3 \oplus d'_2 \oplus d'_3 \oplus d'_4$$
     $$S = (s_3 s_2 s_1)_2 = 4 s_3 + 2 s_2 + s_1 \in \{0, 1, \dots, 7\}$$
  3. **Decision & Correction Logic:**
     - $S = 0$ for all nibbles $\implies$ `DATA OK` / `NO CORRECTION NEEDED`.
     - $S \in \{3, 5, 6, 7\}$ maps directly to the corrupted data bit: $3 \to d_1$, $5 \to d_2$, $6 \to d_3$, $7 \to d_4$.
       - If **1 nibble** has $S \in \{3, 5, 6, 7\}$: flips that exact bit and reports `ERROR DETECTED` / `CORRECTED (Single-bit correction applied; exact if <=1 bit error in nibble)`.
       - If **multiple nibbles** have $S \in \{3, 5, 6, 7\}$: attempts per-nibble flip but conservatively reports `ERROR DETECTED` / `PARTIAL/UNVERIFIED (Multiple nibbles affected)`.
     - If any nibble yields $S \in \{1, 2, 4\}$ (a parity-bit position): since parity bits are transmitted separately and unmodified, this mathematically proves a **multi-bit error within that 4-bit data nibble**, reporting `ERROR DETECTED` / `UNCORRECTABLE (Multi-bit error in nibble)`.

#### Worked Numerical Example (Real Demo Packet #2: `'E'` $\rightarrow$ `'M'`)
- **Sender (Client 1) on byte 1 (`'E'` = `0x45` = `0100 0101`):**
  - High nibble `0100` ($d_1=0, d_2=1, d_3=0, d_4=0$):
    $p_1 = 0\oplus 1\oplus 0 = 1$, $p_2 = 0\oplus 0\oplus 0 = 0$, $p_3 = 1\oplus 0\oplus 0 = 1 \implies (1, 0, 1)$.
  - Low nibble `0101` ($d_1=0, d_2=1, d_3=0, d_4=1$):
    $p_1 = 0\oplus 1\oplus 1 = 0$, $p_2 = 0\oplus 0\oplus 1 = 1$, $p_3 = 1\oplus 0\oplus 1 = 0 \implies (0, 1, 0)$.
- **Server (`BIT_FLIP`):** Flips bit 3 of byte 1 (`'E'` `0100 0101` $\rightarrow$ `'M'` `0100 1101`).
- **Receiver (Client 2) on byte 1 (`'M'` = `0100 1101`):**
  - High nibble `0100` with $(1,0,1)$: $s_1=0, s_2=0, s_3=0 \implies S = 000_2 = 0$ (clean).
  - Low nibble `1101` ($d'_1=1, d'_2=1, d'_3=0, d'_4=1$) with $(p_1, p_2, p_3) = (0, 1, 0)$:
    - $s_1 = 0 \oplus 1 \oplus 1 \oplus 1 = 1$
    - $s_2 = 1 \oplus 1 \oplus 0 \oplus 1 = 1$
    - $s_3 = 0 \oplus 1 \oplus 0 \oplus 1 = 0$
    - $S = (011)_2 = 3 \implies$ codeword position 3 = **$d_1$** (MSB of low nibble, mask `0b1000`).
  - **Correction:** `1101 ^ 1000 = 0101`. Recombining high and low nibbles yields `0100 0101` = `0x45` = `'E'`, restoring the exact original telemetry `TEMP=28.5;HUM=65;AIR=42;PRES=1013.2`.

---

## 5. Wireshark Analysis

Live network traffic was captured on the loopback interface (`lo` on Linux) into the deliverable file **`iot_traffic_capture.pcapng`** (64 total TCP frames across 8 TCP streams, `tcp.stream 0..7`) while executing the three separate processes (`client1.py`, `server.py`, `client2.py`) across all four scenarios (`NONE`, `BIT_FLIP`, `CHAR_SUB`, `CHAR_INS`, `seed=42`).

### 5.1 Subsection A: Inspecting the TCP Connections and Three-Way Handshake

Using the display filter `tcp.port == 5000 || tcp.port == 5001`, Wireshark reveals **two distinct TCP connections per sensor transmission**:

- **Connection 1 (Hop 1 — Client 1 $\rightarrow$ Server):** `127.0.0.1:<ephemeral>` $\leftrightarrow$ `127.0.0.1:5000`
- **Connection 2 (Hop 2 — Server $\rightarrow$ Client 2):** `127.0.0.1:<ephemeral>` $\leftrightarrow$ `127.0.0.1:5001`

Because each hop establishes a fresh TCP connection per packet, the **TCP Three-Way Handshake** is cleanly observable before every telemetry frame:

1. **`SYN` (`Flags: 0x002`):** Initiator sends `Seq=0` (relative), advertising its Initial Sequence Number (ISN) and MSS/Window options.
2. **`SYN, ACK` (`Flags: 0x012`):** Listener replies with `Seq=0`, `Ack=1` (`client_ISN + 1`), acknowledging the client's SYN and proposing its own ISN.
3. **`ACK` (`Flags: 0x010`):** Initiator sends `Seq=1`, `Ack=1` (`server_ISN + 1`), transitioning both endpoints into the `ESTABLISHED` state.

> **[Figure 1: Wireshark Capture Overview (`tcp.port == 5000 || tcp.port == 5001`) showing the two separate TCP connections between Client 1 $\rightarrow$ Server (`:5000`) and Server $\rightarrow$ Client 2 (`:5001`).]**
>
> **[Figure 2: Wireshark TCP Three-Way Handshake (`SYN`, `SYN-ACK`, `ACK`) for Hop 1 (`:5000`) and Hop 2 (`:5001`) using filter `(tcp.port == 5000 || tcp.port == 5001) && tcp.flags.syn == 1`.]**

### 5.2 Subsection B: Inspecting the Data Packets

Applying the filter `(tcp.port == 5000 || tcp.port == 5001) && tcp.len > 0` isolates the data-bearing `PSH, ACK` segments. For a 4-packet test run (`NONE`, `BIT_FLIP`, `CHAR_SUB`, `CHAR_INS`), Wireshark displays 8 data segments (4 pairs of Hop 1 clean frames and Hop 2 forwarded frames). Expanding the **TCP Payload** in the Packet Details pane shows the exact ASCII telemetry and appended control suffix:

```text
IOT-NODE-01|TEMP=28.5;HUM=65;AIR=42;PRES=1013.2|PARITY:0;2DPARITY:11001110010001001011111101101101001_00100010;HAMMING:70:56AB109239988A2B92B249A28AFA539258E2413A949278279188C\n
```

> **[Figure 3: Wireshark Data Packet Inspection (`tcp.port == 5000 && tcp.len > 0`) displaying the uncorrupted 176-byte TCP Payload containing Sensor ID, Telemetry Data, and all three control codes.]**

### 5.3 Subsection C: Inspecting Data Corruption (Application Layer vs. TCP Header)

Comparing the `:5000` (Hop 1) and `:5001` (Hop 2) data segments for the same packet demonstrates how Server-side corruption manifests on the wire:

| Packet | Mode | Hop 1 (`:5000`) Frame & Payload Snippet | Hop 2 (`:5001`) Frame & Payload Snippet | TCP Payload Len | Control Suffix |
| :---: | :--- | :--- | :--- | :---: | :---: |
| #1 | `NONE` | Frame #4 (`41548 -> 5000`): `TEMP=28.5;HUM=65;AIR=42;PRES=1013.2` | Frame #12 (`49090 -> 5001`): `TEMP=28.5;HUM=65;AIR=42;PRES=1013.2` | `176 -> 176` | Identical |
| #2 | `BIT_FLIP` | Frame #20 (`41550 -> 5000`): `TEMP=28.5;HUM=65;AIR=42;PRES=1013.2` | Frame #28 (`49092 -> 5001`): `TMMP=28.5;HUM=65;AIR=42;PRES=1013.2` | `176 -> 176` | Identical |
| #3 | `CHAR_SUB` | Frame #36 (`41566 -> 5000`): `TEMP=28.5;HUM=65;AIR=42;PRES=1013.2` | Frame #44 (`49106 -> 5001`): `TEMP=28.5;HUM=65;AIR=42;PRdS=1013.2` | `176 -> 176` | Identical |
| #4 | `CHAR_INS` | Frame #52 (`41570 -> 5000`): `TEMP=28.5;HUM=65;AIR=42;PRES=1013.2` | Frame #60 (`49118 -> 5001`): `TEMP=28.5;HUM=65;VAIR=42;PRES=1013.2` | `176 -> 177` | Identical |

**Critical Observation:** In every corrupted packet on port `5001`, the **TCP Header** (ports, sequence/acknowledgment numbers, flags, and OS-computed TCP checksum) is completely valid. The corruption exists strictly within the **Application Layer TCP Payload** (`DATA` field). Consequently, TCP's transport layer accepts and delivers the corrupted bytes without error or retransmission, proving why end-to-end application-layer error detection at Client 2 is indispensable.

> **[Figure 4: Side-by-Side Wireshark TCP Payload Comparison — Hop 1 Clean Payload (`TEMP=28.5;...`, 176 bytes) vs. Hop 2 Corrupted Payload (`TMMP=28.5;...` / `VAIR=42;...`, 176–177 bytes) showing unmodified control codes and valid TCP Header.]**

### 5.4 Subsection D: Inspecting the TCP Packet Structure and ACK Reliability Mechanism

Inspecting the **Transmission Control Protocol** tree of a `PSH, ACK` data segment and its corresponding `ACK` reply confirms the following fields:

| TCP Field | Observed Value (Example: Hop 1, Packet #1) | Technical Explanation |
| :--- | :--- | :--- |
| **Source Port / Destination Port** | `41548` $\rightarrow$ `5000` (Hop 1, Frame #4)<br>`49090` $\rightarrow$ `5001` (Hop 2, Frame #12) | Ephemeral OS-assigned client port communicating with the well-defined listening port of the Server (`5000`) or Client 2 (`5001`). |
| **Sequence Number (`Seq`)** | `1` (relative) | Byte offset of the first payload byte in this segment after the 1-byte virtual `SYN` sequence space. |
| **Acknowledgment Number (`Ack`)** | `1` on data segment;<br>`177` (`1 + 176`) on receiver's `ACK` | Cumulative byte offset the receiver expects next. Advancing `Ack` from `1` to `177` confirms error-free transport receipt of all 176 bytes. |
| **TCP Flags** | `SYN`, `SYN-ACK`, `PSH-ACK`, `ACK`, `FIN-ACK` | Control connection setup (`SYN`), immediate delivery of buffered application data (`PSH`), receipt confirmation (`ACK`), and graceful teardown (`FIN`). |
| **Header Length** | `32 bytes` (Linux loopback; 20 B base + 12 B options) | Indicates where the TCP header ends and the Application Layer payload begins. |
| **Payload Length (`TCP Segment Len`)** | `176 bytes` (`NONE`, `BIT_FLIP`, `CHAR_SUB`);<br>`177 bytes` (`CHAR_INS`) | Exact number of application bytes carried by the segment (including the `\n` frame delimiter). |
| **TCP Payload** | `IOT-NODE-01\|TEMP=28.5;...` | Raw `latin-1` encoded application message. |

**TCP ACK Reliability Mechanism:** After Client 1 transmits the 176-byte `PSH, ACK` segment (`Seq=1, Len=176`), the Server's TCP stack immediately replies with a pure `ACK` segment carrying `Ack=177` (`Seq + Len`). This cumulative acknowledgment notifies the sender that bytes `1..176` arrived intact and may be cleared from the retransmission buffer. If a segment were dropped or damaged on a physical link, the receiver would not advance `Ack`, causing the sender's retransmission timer (RTO) to expire and retransmit the missing segment.

> **[Figure 5: Wireshark Expanded TCP Header Details showing Source/Destination Ports, Sequence Number (`Seq=1`), Acknowledgment Number (`Ack=177`), Flags (`PSH, ACK`), Header Length, Payload Length (`176`), and TCP Payload.]**

---

## 6. Test Results

All experiments were executed end-to-end over real localhost TCP sockets (`run_demo.py --delay 0.1`, `seed=42`) and verified with the automated test suite (`python3 -m unittest discover -s tests -v`: **36/36 tests passed**).

### 6.1 Single-Payload Four-Scenario Comparison (`run_demo.py`, `seed=42`)

**Reference Sensor Payload:** `TEMP=28.5;HUM=65;AIR=42;PRES=1013.2` (35 bytes / 280 bits, 124 `1`-bits, 70 nibbles, 176-byte wire packet).

| # | Error Mode | Injected Change on Server | Parity Bit (Even) | 2D Parity ($35 \times 8$) | Hamming(7,4) Detection | Hamming(7,4) Correction | Exact Recovery? |
| :-: | :--- | :--- | :---: | :---: | :---: | :--- | :---: |
| **1** | `NONE` | None (clean transmission) | `DATA OK` | `DATA OK` | `DATA OK` | `NO CORRECTION NEEDED` | YES (Clean) |
| **2** | `BIT_FLIP` | Byte 1, bit 3: `'E'` (`01000101`) $\rightarrow$ `'M'` (`01001101`) | `DATA CORRUPTED` | `DATA CORRUPTED` *(row `[1]`, col `[4]`)* | `ERROR DETECTED` *(byte 1 low, pos 3, `011`)* | `CORRECTED (Single-bit correction applied; exact if <=1 bit error in nibble)` | **YES (Fixed)** |
| **3** | `CHAR_SUB` | Index 26: `'E'` (`01000101`) $\rightarrow$ `'d'` (`01100100`) *[2 bits]* | `DATA OK` *(Missed! 124 1-bits)* | `DATA CORRUPTED` *(cols `[2, 7]`)* | `ERROR DETECTED` *(2 nibbles in byte 26)* | `PARTIAL/UNVERIFIED (Multiple nibbles affected)` | YES (Fixed)* |
| **4** | `CHAR_INS` | Inserted `'V'` (`01010110`, 4 ones) at index 17 *[35 $\rightarrow$ 36 B]* | `DATA OK` *(Missed! 128 1-bits)* | `DATA CORRUPTED` *(35 vs. 36 rows)* | `ERROR DETECTED` *(70 vs. 72 nibbles)* | `NOT POSSIBLE (Length/Frame Mismatch)` | N/A |

*\*Note on Packet #3 (`CHAR_SUB`): Because the 2 flipped bits in `'E' -> 'd'` landed in two different nibbles of byte 26 (1 bit in the high nibble, 1 bit in the low nibble), per-nibble single-bit correction happened to reconstruct the original string; however, Client 2 accurately labels the status `PARTIAL/UNVERIFIED` because multi-nibble corruption cannot be guaranteed to recover in general.*

> **[Figure 6: Terminal Screenshots of Client 1 (Sender Calculation Breakdown), Server (Error Injection Logs), and Client 2 (Verification Comparison Tables & Hamming Detection/Correction Box) across all 4 scenarios.]**

### 6.2 Empirical 200-Trial Statistical Benchmark (`tests/test_integration.py`)

To move beyond single-seed observations and measure true probabilistic performance, `test_statistical_benchmark_200_trials` ran **200 randomized telemetry payloads per error mode** (800 total trials):

| Error Mode | Parity Bit (Even) Detection | 2D Parity ($N \times 8$) Detection | Hamming(7,4) Detection | Hamming(7,4) Exact Recovery |
| :--- | :---: | :---: | :---: | :---: |
| **`NONE`** *(Clean)* | 0 / 200 (**0.0%**) | 0 / 200 (**0.0%**) | 0 / 200 (**0.0%**) | 0 / 200 (0.0%) |
| **`BIT_FLIP`** *(1-bit)* | 200 / 200 (**100.0%**) | 200 / 200 (**100.0%**) | 200 / 200 (**100.0%**) | 200 / 200 (**100.0%**) |
| **`CHAR_SUB`** *(1-char)* | 107 / 200 (**53.5%**) | 200 / 200 (**100.0%**) | 198 / 200 (**99.0%**) | 24 / 200 (**12.0%**) |
| **`CHAR_INS`** *(+1 char)* | 94 / 200 (**47.0%**) | 200 / 200 (**100.0%**) | 200 / 200 (**100.0%**) | 0 / 200 (**0.0%**) |

---

## 7. Conclusion and Evaluation

The end-to-end TCP tests and 200-trial statistical benchmark confirm the exact theoretical capabilities and mathematical limitations of each assigned error detection algorithm:

1. **No-Error Baseline (`NONE`):** All three algorithms achieved a **0.0% false-positive rate** (200/200 `DATA OK`), verifying correct implementation of both sender and receiver calculations and framing integrity.

2. **Parity Bit (Even) — Lowest Overhead, Severely Limited Detection:**
   - **Strength:** Detects **100.0%** of single-bit flips (`BIT_FLIP`) and any odd number of bit errors with only 1 bit of overhead.
   - **Limitation:** Fundamentally blind to any **even number of bit flips**. In `CHAR_SUB`, approximately half of all random ASCII substitutions alter an even number of bits (e.g., `'E' -> 'd'` flips 2 bits), yielding only **53.5%** detection (107/200). Similarly, in `CHAR_INS`, inserting any character with an even number of `1`-bits (such as `'V'` = `01010110`, four `1`s) preserves the overall parity, yielding only **47.0%** detection (94/200). Thus, simple parity is unsuitable as a standalone integrity check for IoT telemetry.

3. **2D Parity ($N \times 8$) — 100% Detection Across All Assigned Error Modes:**
   - **Strength:** Achieved **100.0% detection** across `BIT_FLIP` (200/200), `CHAR_SUB` (200/200), and `CHAR_INS` (200/200). For `BIT_FLIP`, it uniquely pinpoints both the corrupted byte (row) and bit position (column). For `CHAR_SUB`, even when an even number of bits flip within a single byte (canceling that row's parity), every flipped bit lies in a distinct column and therefore triggers column parity mismatches. For `CHAR_INS`, the matrix dimension check ($N \neq N+1$) catches 100% of insertions immediately.
   - **Theoretical Limitation:** 2D Parity has a known **4-bit rectangular blind spot**: if 4 bits flip simultaneously at the corners of a $2 \times 2$ rectangle (the same two columns across two different rows), both rows and both columns experience an even number of flips, canceling all parity checks. This edge case is explicitly demonstrated and verified in our unit test `test_four_bit_rectangle_cancellation_edge_case`.

4. **Hamming Code $(7,4)$ — Detection Plus Forward Error Correction:**
   - **Strength:** Achieved **100.0% detection AND 100.0% exact single-bit recovery** on `BIT_FLIP` (200/200), eliminating the need for retransmission on single-bit channel noise. On `CHAR_INS`, the explicit nibble-count check (`2N` vs. `2N'`) achieved **100.0% detection** (200/200) while accurately reporting `NOT POSSIBLE (Length/Frame Mismatch)`.
   - **Why `CHAR_SUB` Detection is 99.0% (198/200) Instead of 100%:** Hamming(7,4) has minimum Hamming distance $d_{\min} = 3$, guaranteeing detection of all 1-bit and 2-bit errors within a 4-bit nibble. However, because the 3 parity bits $(p_1, p_2, p_3)$ are transmitted unmodified in the control header, a **weight-3 data-only error** of the form $\Delta = (\Delta d_1, \Delta d_2, \Delta d_3, \Delta d_4) = (1, 1, 1, 0)$ (`0xE`) satisfies $\Delta p_1 = \Delta p_2 = \Delta p_3 = 0$ (since $1\oplus 1\oplus 0 = 0$). Whenever a random printable ASCII substitution happens to XOR a character by `0x0E`, the low nibble shifts to another valid codeword with identical parity bits (syndrome `000`), escaping detection with probability $\approx 1/92 \approx 1.09\%$ — closely matching our empirical 2/200 misses.
   - **Correction Scope:** On `CHAR_SUB`, exact recovery succeeded in **12.0%** (24/200) of trials—specifically when the substitution happened to flip at most 1 bit per nibble. When $\ge 2$ bits flip in the same nibble, Hamming(7,4) either detects an uncorrectable parity-position syndrome ($S \in \{1, 2, 4\}$) or mis-corrects a third bit, confirming why Hamming(7,4) provides guaranteed correction only for single-bit errors per codeword.

5. **Overall System Assessment:** Combining real multi-process TCP socket programming, Wireshark packet inspection, and comparative multi-algorithm verification clearly illustrates the trade-off between **control overhead**, **detection coverage**, and **forward error correction** in IoT sensor networks. While TCP ensures reliable hop-by-hop transport, application-layer schemes such as 2D Parity and Hamming(7,4) provide vital end-to-end visibility—and, for single-bit errors, autonomous recovery—across intermediate gateways.
