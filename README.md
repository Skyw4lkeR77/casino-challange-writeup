# 🎰 Casino — CTF Writeup

| Field       | Value                                      |
|-------------|--------------------------------------------|
| **Challenge** | Casino                                   |
| **Category**  | Crypto                                   |
| **Points**    | 672                                      |
| **Author**    | bz                                       |
| **Flag**      | `CBC{st0p_gambling_st4rt_predicting!!_f8cad9}` |

---

## 📜 Challenge Description

> *Starline Casino gives every guest a private randomness stream, and every round still prints a public ticket ID for audit review.*
>
> `nc crypto.cbd2026.cloud 1337`

We're given the server source code ([chall.py](file:///c:/projekan/hack-web2/casino/chall.py)) and need to earn 50,000 credits to buy the flag, starting from only 1,000.

---

## 🔍 Source Code Analysis

### Overview

The server implements a casino with two games (**roulette** and **slots**) and a VIP shop:

```python
FLAG_PRICE = 50000
STARTING_BALANCE = 1000
```

The random number generator is initialized with a cryptographically secure 256-bit seed:

```python
rng = random.Random(secrets.randbits(256))
```

Both games call the same function to generate randomness:

```python
def next_ticket(rng):
    return rng.getrandbits(32)
```

### The Vulnerability: Leaked Ticket IDs

After every round, the server **prints the raw 32-bit RNG output** as a "ticket ID for audit review":

```python
# In play_roulette():
print(f'ticket id: {ticket:08x}')

# In play_slots():
print(f'ticket id: {ticket:08x}')
```

This is the critical vulnerability. Each `rng.getrandbits(32)` call produces exactly **one tempered MT19937 word**, and the server gives it to us in plaintext.

### Game Mechanics

**Roulette:**
- Bet on a number 0–36
- Winning number = `ticket % 37`
- Correct guess → **36× payout** (net 35× profit)

**Slots:**
- Three reels determined by bits `[0:1]`, `[2:3]`, `[4:5]` of the ticket
- All three match → **8× payout**
- Only 4 symbols, so ~1/16 chance of winning

---

## 🧠 Background: Mersenne Twister (MT19937)

Python's `random.Random` uses the **Mersenne Twister** PRNG (MT19937), which has the following properties:

| Property       | Value |
|----------------|-------|
| State size     | 624 × 32-bit words (19,937 bits) |
| Period         | 2¹⁹⁹³⁷ − 1 |
| Output         | 32-bit tempered words |

### How MT19937 Works

```mermaid
flowchart LR
    A["Internal State<br/>624 × 32-bit words"] -->|"twist()"| B["Twisted State<br/>624 × 32-bit words"]
    B -->|"temper()"| C["Output<br/>32-bit value"]
    C -->|"untemper()"| A
```

1. The state array `mt[0..623]` holds 624 words
2. When outputting, each word goes through a **tempering transform** (a bijective function)
3. After all 624 words are consumed, a **twist** operation generates the next 624 words

### The Tempering Transform

The tempering function is a series of XOR-shift operations:

```python
def temper(y):
    y ^= y >> 11
    y ^= (y << 7)  & 0x9D2C5680
    y ^= (y << 15) & 0xEFC60000
    y ^= y >> 18
    return y
```

> [!IMPORTANT]
> Because tempering is a **bijection** (one-to-one mapping), it can be **reversed**. Given a tempered output, we can recover the original state word.

### Untempering

Each step of tempering can be inverted:

```python
def untemper(y):
    # Undo: y ^= y >> 18
    y ^= y >> 18

    # Undo: y ^= (y << 15) & 0xEFC60000
    y ^= (y << 15) & 0xEFC60000

    # Undo: y ^= (y << 7) & 0x9D2C5680  (iterative)
    tmp = y
    for _ in range(4):
        tmp = y ^ ((tmp << 7) & 0x9D2C5680)
    y = tmp

    # Undo: y ^= y >> 11 (two passes)
    tmp = y
    tmp = y ^ (tmp >> 11)
    y = y ^ (tmp >> 11)

    return y & 0xFFFFFFFF
```

The left-shift inversions require iteration because the shifted bits overlap with the original — but since bits shift by 7 at a time over a 32-bit word, 4 iterations are sufficient to fully recover the original.

---

## 🎯 Attack Strategy

### The Key Insight

Since each `getrandbits(32)` call consumes exactly **one** MT19937 state word, and the ticket ID gives us that exact output, we can:

1. **Collect 624 consecutive outputs** → one full state cycle
2. **Untemper each output** → recover the raw internal state
3. **Simulate the twist** → predict all future outputs
4. **Win roulette deterministically** → reach 50,000 credits

### Execution Plan

```mermaid
flowchart TD
    A["Phase 1: Data Collection<br/>Play 624 rounds of slots (stake=1)<br/>Collect all ticket IDs"] --> B["Phase 2: State Recovery<br/>Untemper 624 outputs<br/>Reconstruct mt[0..623]"]
    B --> C["Phase 3: Exploitation<br/>Predict next ticket → winning number<br/>Go all-in on roulette"]
    C --> D["Phase 4: Profit<br/>Balance ≥ 50,000<br/>Buy the flag"]
```

### Why Slots for Data Collection?

- Slots only requires one input (stake), making I/O simpler
- Minimum stake is 1 credit, so we lose at most 1 per round
- Even with occasional wins (~1/16 chance × 8× payout), we maintain enough balance
- After 624 rounds: worst case ~376 credits, typical case ~650+ credits

### Math: How Many Wins to Reach 50,000?

With roulette's 36× payout going all-in each time:

| Round | Balance (example) |
|-------|-------------------|
| Start | ~675              |
| Win 1 | 675 × 36 = **24,300** |
| Win 2 | 24,300 × 36 = **874,800** ✅ |

Just **2 correct predictions** are sufficient!

---

## 💻 Exploit Implementation

### Full Solve Script

```python
#!/usr/bin/env python3
from pwn import *

# ─── MT19937 Untemper / State Recovery ──────────────────────────

def untemper(y):
    y ^= y >> 18
    y ^= (y << 15) & 0xEFC60000
    tmp = y
    for _ in range(4):
        tmp = y ^ ((tmp << 7) & 0x9D2C5680)
    y = tmp
    tmp = y
    tmp = y ^ (tmp >> 11)
    y = y ^ (tmp >> 11)
    return y & 0xFFFFFFFF

def temper(y):
    y ^= y >> 11
    y ^= (y << 7) & 0x9D2C5680
    y ^= (y << 15) & 0xEFC60000
    y ^= y >> 18
    return y & 0xFFFFFFFF

class MT19937Predictor:
    def __init__(self):
        self.mt = [0] * 624
        self.index = 0

    def feed(self, values):
        assert len(values) == 624
        for i in range(624):
            self.mt[i] = untemper(values[i])
        self.index = 624

    def _twist(self):
        for i in range(624):
            y = (self.mt[i] & 0x80000000) | (self.mt[(i+1) % 624] & 0x7FFFFFFF)
            self.mt[i] = self.mt[(i+397) % 624] ^ (y >> 1)
            if y & 1:
                self.mt[i] ^= 0x9908B0DF
        self.index = 0

    def predict_u32(self):
        if self.index >= 624:
            self._twist()
        y = self.mt[self.index]
        self.index += 1
        return temper(y)

# ─── Exploit ────────────────────────────────────────────────────

def main():
    r = remote("crypto.cbd2026.cloud", 1337)
    r.timeout = 30
    r.recvuntil(b"> ")

    tickets = []

    # Phase 1: Collect 624 ticket IDs
    for i in range(624):
        r.sendline(b"2")             # Play slots
        r.recvuntil(b"stake: ")
        r.sendline(b"1")             # Minimum bet
        r.recvuntil(b"ticket id: ")
        ticket = int(r.recvline().strip(), 16)
        tickets.append(ticket)
        r.recvuntil(b"> ")

    # Phase 2: Recover MT state
    predictor = MT19937Predictor()
    predictor.feed(tickets)

    # Phase 3: Verify prediction, then go all-in
    predicted = predictor.predict_u32()
    r.sendline(b"1")                 # Roulette
    r.recvuntil(b"stake: ")
    r.sendline(b"1")                 # Test bet
    r.recvuntil(b"number (0-36): ")
    r.sendline(str(predicted % 37).encode())
    r.recvuntil(b"ticket id: ")
    actual = int(r.recvline().strip(), 16)
    assert predicted == actual        # Sanity check

    # Parse balance, then go all-in
    r.recvuntil(b"Balance: ")
    balance = int(r.recvuntil(b" credits").replace(b" credits", b""))
    r.recvuntil(b"> ")

    while balance < 50000:
        predicted = predictor.predict_u32()
        r.sendline(b"1")
        r.recvuntil(b"stake: ")
        r.sendline(str(balance).encode())
        r.recvuntil(b"number (0-36): ")
        r.sendline(str(predicted % 37).encode())
        r.recvuntil(b"ticket id: ")
        r.recvline()
        r.recvline()  # outcome
        balance *= 36
        if balance < 50000:
            r.recvuntil(b"> ")

    # Phase 4: Buy flag
    r.recvuntil(b"> ")
    r.sendline(b"3")
    print(r.recvline().strip().decode())
    r.close()

if __name__ == "__main__":
    main()
```

---

## 🏃 Execution Log

```
[+] Opening connection to crypto.cbd2026.cloud on port 1337: Done
[*] Connected to Starline Casino
[*] Phase 1: Collecting 624 MT19937 outputs...
[*]   Collected 100/624 tickets
[*]   Collected 200/624 tickets
[*]   Collected 300/624 tickets
[*]   Collected 400/624 tickets
[*]   Collected 500/624 tickets
[*]   Collected 600/624 tickets
[*]   Collected 624/624 tickets
[*] Phase 2: Recovering MT19937 state...
[+] MT19937 state recovered!
[*] Phase 3: Predicting roulette to win credits...
[*]   Test: predicted=07772d8b actual=07772d8b -> jackpot hit, paid 36 credits
[+] Prediction confirmed! Going all-in...
[*]   Current balance: 675
[*]   Round 1: wheel=27 red predicted=121db968 actual=121db968 -> jackpot hit, paid 24300 credits
[+]   Won! Balance now: 24300
[*]   Round 2: wheel=34 black predicted=3168aea6 actual=3168aea6 -> jackpot hit, paid 874800 credits
[+]   Won! Balance now: 874800
[*] Final balance: 874800. Buying the flag!
[+] FLAG: CBC{st0p_gambling_st4rt_predicting!!_f8cad9}
```

---

## 🔑 Flag

```
CBC{st0p_gambling_st4rt_predicting!!_f8cad9}
```

---

## 📚 Key Takeaways

> [!CAUTION]
> **Never use `random.Random` for security-sensitive applications.** It is a deterministic PRNG (Mersenne Twister) whose state can be fully recovered from 624 consecutive 32-bit outputs.

### Lessons Learned

1. **MT19937 is not cryptographically secure.** Despite being seeded with `secrets.randbits(256)`, the seed strength is irrelevant — the *outputs* themselves leak the state.

2. **The tempering transform is reversible.** It's a bijection designed for statistical quality, not security. Every output can be untampered to recover the raw state word.

3. **Leaking internal state = game over.** The "ticket ID for audit review" sounded innocuous but gave away the exact PRNG output each round.

4. **Fix:** Use `secrets.SystemRandom()` or `os.urandom()` for any application where unpredictability matters. These draw from the OS CSPRNG and cannot be predicted from outputs.

### References

- [MT19937 Wikipedia](https://en.wikipedia.org/wiki/Mersenne_Twister)
- [Cracking MT19937 — Cryptopals Challenge Set 3](https://cryptopals.com/sets/3/challenges/23)
- [Python `random` module documentation](https://docs.python.org/3/library/random.html) — *"Warning: The pseudo-random generators of this module should not be used for security purposes."*
