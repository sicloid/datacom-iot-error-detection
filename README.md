# IoT Sensor Network Data Transmission, Error Detection, and Packet Analysis

A three-component Python TCP socket application demonstrating IoT sensor telemetry transmission, controlled channel error injection, multi-algorithm error detection (and single-bit error correction), and real-time packet inspection with Wireshark.

Built strictly to satisfy the **Data Communications Project Assignment** (*Data Transmission, Error Detection, and Packet Analysis with Wireshark in IoT Sensor Networks*) using only the Python 3 standard library (`socket`, `argparse`, `json`, `random`, `unittest`, `subprocess`).

---

## Assigned Scenario Summary

| Category | Assigned Methods |
| :--- | :--- |
| **Error Detection Algorithms** (Client 1 & Client 2) | 1. **Parity Bit (Even)** — single overall even-parity bit over all 8-bit bytes<br>2. **2D Parity ($N \times 8$)** — row and column even parity over the $N \times 8$ bit matrix<br>3. **Hamming Code $(7,4)$** — per-nibble $(p_1, p_2, p_3)$ parity with separate **error detection** and **single-bit error correction** reporting |
| **Error Injection Methods** (Server) | 0. **No Error (`NONE`)** — clean baseline transmission (all 3 algorithms report `DATA OK`)<br>1. **Bit Flip (`BIT_FLIP`)** — flips 1 random bit in a single byte<br>2. **Character Substitution (`CHAR_SUB`)** — replaces 1 random character with another printable ASCII character<br>3. **Character Insertion (`CHAR_INS`)** — inserts 1 random printable ASCII character at a random index |

### Combined Packet Format (Newline-Framed over TCP)

```text
SENSOR_ID|DATA|PARITY:<val>;2DPARITY:<rows>_<cols>;HAMMING:<num_nibbles>:<parity_hex>\n
```

Example (176 bytes including trailing `\n`):

```text
IOT-NODE-01|TEMP=28.5;HUM=65;AIR=42;PRES=1013.2|PARITY:0;2DPARITY:11001110010001001011111101101101001_00100010;HAMMING:70:56AB109239988A2B92B249A28AFA539258E2413A949278279188C
```

---

## Folder Structure

```text
iot_error_detection/
├── client1.py                  # Client 1: IoT Sensor Node (sender -> 127.0.0.1:5000)
├── server.py                   # Server: IoT Gateway & Data Corruptor (5000 -> 5001)
├── client2.py                  # Client 2: IoT Monitoring Center (receiver on 127.0.0.1:5001)
├── run_demo.py                 # Automated 3-process TCP demo cycling all 4 error modes
├── common/
│   ├── __init__.py
│   ├── protocol.py             # Packet framing (\n), serialization, parsing, TCP helpers
│   ├── error_detection.py      # Parity Bit (Even), 2D Parity (Nx8), Hamming(7,4)
│   └── error_injection.py      # NONE, BIT_FLIP, CHAR_SUB, CHAR_INS injectors
├── tests/
│   ├── test_algorithms.py      # 30 unit tests for protocol, detection, and injection
│   └── test_integration.py     # 6 real multi-process TCP tests + 200-trial benchmark
├── README.md                   # Project overview and usage instructions
├── WIRESHARK_GUIDE.md          # Step-by-step Wireshark capture & live presentation guide
└── PROJECT_REPORT.md           # Complete academic project report (Sections 1–7)
```

---

## Requirements

- **Python 3.10+** (standard library only; zero external `pip` dependencies)
- **Wireshark** (with Npcap loopback support on Windows, or `lo` / `lo0` capture on Linux/macOS)

---

## Quick Start

### Option A: Manual 3-Terminal Execution (Recommended for Live Presentation)

Open **three separate terminals** inside `iot_error_detection/` and start the components in reverse topology order (`Client 2` $\rightarrow$ `Server` $\rightarrow$ `Client 1`):

**Terminal 1 — Client 2 (IoT Monitoring Center, listens on port `5001`):**
```bash
python3 client2.py
```

**Terminal 2 — Server (IoT Gateway & Corruptor, listens on port `5000`, forwards to `5001`):**
```bash
python3 server.py --mode interactive
```
*(When each packet arrives from Client 1, the Server prompts you to select `0: NONE`, `1: BIT_FLIP`, `2: CHAR_SUB`, or `3: CHAR_INS`.)*

**Terminal 3 — Client 1 (IoT Sensor Node, connects to `127.0.0.1:5000`):**
```bash
python3 client1.py
```
*(Interactive menu: `1. Auto-generate IoT sensor data`, `2. Enter custom sensor data`, `3. Send sample data (TEMP=28.5;HUM=65;AIR=42;PRES=1013.2)`, `4. Exit`.)*

> **Tip:** Press `Ctrl+C` in Client 2 at the end of your demo to print the full **Session History Summary** table comparing all received packets.

### Option B: Automated End-to-End Demo (Ideal for Fast Wireshark Capture)

Runs `client2.py`, `server.py --mode cycle`, and `client1.py` as **three real, separate OS processes** communicating over `127.0.0.1:5000` and `127.0.0.1:5001`, sending the exact same payload 4 times (`NONE`, `BIT_FLIP`, `CHAR_SUB`, `CHAR_INS`) and printing the final comparison table:

```bash
python3 run_demo.py --delay 0.35
```

Custom options:
```bash
python3 run_demo.py --data "TEMP=28.5;HUM=65;AIR=42;PRES=1013.2" --seed 42 --delay 0.2
```

### Non-Interactive CLI Flags

Each component also supports full CLI automation:
```bash
# Client 2: stop after 4 packets and export structured JSON
python3 client2.py --host 127.0.0.1 --port 5001 --max-packets 4 --json-out results.json

# Server: cycle through NONE, BIT_FLIP, CHAR_SUB, CHAR_INS deterministically
python3 server.py --listen-port 5000 --client2-port 5001 --mode cycle --seed 42 --max-packets 4

# Client 1: send 4 packets with a fixed payload or auto-generated telemetry
python3 client1.py --host 127.0.0.1 --port 5000 --data "TEMP=28.5;HUM=65;AIR=42;PRES=1013.2" --count 4 --delay 0.3
python3 client1.py --sensor-id IOT-NODE-01 --auto --seed 123 --count 4
```

---

## Running the Test Suites

Run all **36 tests** (30 algorithm/protocol unit tests + 6 real multi-process TCP integration tests including the 200-trial statistical benchmark):

```bash
python3 -m unittest discover -s tests -v
```

Run individual suites:
```bash
python3 -m unittest tests/test_algorithms.py -v
python3 -m unittest tests/test_integration.py -v
```

### Verified 200-Trial Empirical Benchmark (`tests/test_integration.py`)

| Error Mode | Parity Bit (Even) | 2D Parity ($N \times 8$) | Hamming(7,4) Detection | Hamming(7,4) Exact Fix |
| :--- | :---: | :---: | :---: | :---: |
| `NONE` | 0/200 (0.0%) | 0/200 (0.0%) | 0/200 (0.0%) | 0/200 (0.0%) |
| `BIT_FLIP` | 200/200 (100.0%) | 200/200 (100.0%) | 200/200 (100.0%) | 200/200 (100.0%) |
| `CHAR_SUB` | 107/200 (53.5%) | 200/200 (100.0%) | 198/200 (99.0%) | 24/200 (12.0%) |
| `CHAR_INS` | 94/200 (47.0%) | 200/200 (100.0%) | 200/200 (100.0%) | 0/200 (0.0%) |

---

## Wireshark Quick Filter Cheat Sheet

Capture on the loopback interface (`lo` on Linux, `Adapter for loopback traffic capture` on Windows/Npcap, `lo0` on macOS). See [WIRESHARK_GUIDE.md](WIRESHARK_GUIDE.md) for the complete walkthrough and live presentation script.

| Purpose | Wireshark Display Filter |
| :--- | :--- |
| All traffic for both hops (Client 1 $\leftrightarrow$ Server $\leftrightarrow$ Client 2) | `tcp.port == 5000 \|\| tcp.port == 5001` |
| Hop 1 only (Client 1 $\rightarrow$ Server, clean packets) | `tcp.port == 5000` |
| Hop 2 only (Server $\rightarrow$ Client 2, corrupted packets) | `tcp.port == 5001` |
| TCP Three-Way Handshake packets (`SYN`, `SYN-ACK`) | `(tcp.port == 5000 \|\| tcp.port == 5001) && tcp.flags.syn == 1` |
| Data-bearing TCP segments only (non-empty TCP Payload) | `(tcp.port == 5000 \|\| tcp.port == 5001) && tcp.len > 0` |
| Clean vs. corrupted payload comparison for both hops | `tcp.len > 0 && (tcp.port == 5000 \|\| tcp.port == 5001)` |
