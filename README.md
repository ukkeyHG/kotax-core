# KotaX Core (KTXC)

**GhostRider PoW & DIP3 Masternode cryptocurrency built on Dash Core v24.0.7.**

CPU-friendly mining with **0.00% dev fee**, a resilient **30-minute difficulty rescue rule (DGW v3)**, and clean reward sharing between miners and masternodes (no governance superblocks, no platform burn).

---

## Official Links

- **Website**: https://kotaxd.ukkey3.space/
- **Releases (Binaries & Checksums)**: https://github.com/ukkeyHG/kotax-core/releases/latest
- **Mining Pool (`ukkey3 Pool`)**: https://pool.ukkey3.space/ (`stratum+tcp://pool.ukkey3.space:4001`)
- **Block Explorer**: https://explorer.ukkey3.space/kotax
- **CPU Miner (`kotax-miner`, Dev Fee 0%)**: https://github.com/ukkeyHG/kotax-miner
- **Explorer Source**: https://github.com/ukkeyHG/ukkey3-explorer
- **Pool Source**: https://github.com/ukkeyHG/ukkey3-nomp

---

## Specifications

| Parameter | Value |
| --- | --- |
| **Name / Ticker** | KotaX Core (`KTXC`) |
| **Base Codebase** | Dash Core `v24.0.7` |
| **PoW Algorithm** | GhostRider (CPU-oriented, AVX2 / VAES optimized) |
| **Block Time** | 180 seconds (3 min) |
| **Difficulty Adjustment** | Dark Gravity Wave v3 (24 blocks) + 30-min rescue (4× easier per 30-min step down to `powLimit`) |
| **Max Supply** | 100,000,000 KTXC (theoretical emission ~70,080,000 KTXC) |
| **Initial Block Reward** | 100 KTXC (`-25%` every 175,200 blocks / ~1 year) |
| **Coinbase Maturity** | 101 confirmations (~5 hours) |
| **Masternode Collateral** | Regular MN: `10,000 KTXC` (`voting_weight = 1`) / Evo Node: `40,000 KTXC` (`voting_weight = 4`) |
| **Mainnet Ports** | P2P: `34567` / RPC: `34568` |
| **Address Prefix** | `K...` (45) / Script: `L...` (48) |
| **Premine / Dev Fee** | **0% / 0%** |

---

## Emission & Reward Schedule

| Period | Block Height | Block Reward | Miner Share | Miner (KTXC) | MN Share | MN (KTXC) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Grace Period | `1 – 1,000` | 100.00000000 | 100% | 100.00000000 | 0% | 0.00000000 |
| Year 1 | `1,001 – 175,200` | 100.00000000 | 80% | 80.00000000 | 20% | 20.00000000 |
| Year 2 | `175,201 – 350,400` | 75.00000000 | 70% | 52.50000000 | 30% | 22.50000000 |
| Year 3 | `350,401 – 525,600` | 56.25000000 | 60% | 33.75000000 | 40% | 22.50000000 |
| Year 4 | `525,601 – 700,800` | 42.18750000 | 50% | 21.09375000 | 50% | 21.09375000 |
| Year 5 | `700,801 – 876,000` | 31.64062500 | 40% | 12.65625000 | 60% | 18.98437500 |
| Year 6 | `876,001 – 1,051,200` | 23.73046875 | 30% | 7.11914063 | 70% | 16.61132812 |
| Year 7+ | `1,051,201+` | `-25% / year` | 30% | Remainder | 70% | Floored |

> Reward yield per collateral KTXC is **identical** between Regular MN (`10,000 KTXC`) and Evo Node (`40,000 KTXC`).

---

## Downloads & Quick Start

Pre-built binaries are published on [Releases](https://github.com/ukkeyHG/kotax-core/releases/latest) along with `SHA256SUMS.txt`:

- **Windows 64-bit**: `kotax-core-v1.0.0-win64.zip` (`kotax-qt.exe`, `kotaxd.exe`, `kotax-cli.exe`, `kotax-tx.exe`, `kotax-util.exe`, `kotax-wallet.exe`)
- **Linux Ubuntu 22.04+ (CLI/Daemon)**: `kotax-core-v1.0.0-linux64-ubuntu22.tar.gz` (GLIBC 2.35 compatible)
- **Linux 64-bit (GUI)**: `kotax-core-v1.0.0-linux64-qt.tar.gz` (`kotax-qt`)

### Sample `kotax.conf`

Place in `%APPDATA%\KotaXCore\kotax.conf` (Windows) or `~/.kotaxcore/kotax.conf` (Linux):

```ini
server=1
listen=1
# Optional seed hints if needed during initial startup
addnode=dnsseed.ukkey3.space:34567
addnode=pool.ukkey3.space:34567
```

### Importing a `vanitygen++` Private Key (Descriptor Wallet)

Dash Core v24 uses **Descriptor wallets**, so legacy `importprivkey` returns `code -4`. In the Qt Console (**Window → Console**):

```text
# 1. Verify "hasprivatekeys": true and copy only the 8-char "checksum"
getdescriptorinfo "pkh(YOUR_WIF_PRIVATE_KEY)"

# 2. Import using your original WIF private key + checksum
importdescriptors '[{"desc":"pkh(YOUR_WIF_PRIVATE_KEY)#CHECKSUM","timestamp":"now","label":"vanity"}]'
```

---

## Mining Quick Start

Use the official 0% dev-fee miner **[kotax-miner](https://github.com/ukkeyHG/kotax-miner)**:

- **Pool Mining (Recommended)**:
  ```bash
  kotax-miner -a gr -o stratum+tcp://pool.ukkey3.space:4001 -u YOUR_KTXC_ADDRESS.rig1 -p x
  ```
- **Solo Mining (Windows)**:
  1. Add `server=1` to `%APPDATA%\KotaXCore\kotax.conf` and restart `kotax-qt.exe`.
  2. Run `kotax-solo-bridge.exe --network main --host 127.0.0.1 --port 3333`.
  3. Run `kotax-miner.exe -a gr -o stratum+tcp://127.0.0.1:3333 -u YOUR_KTXC_ADDRESS -p x`.

> **Antivirus Notice**: Cryptocurrency wallets and miners are sometimes flagged as false positives by antivirus software (Windows Defender / ESET, etc.). Always verify downloaded files against `SHA256SUMS.txt` or build directly from source.

---

## Masternode Setup (Overview)

- Keep collateral coins (`10,000 KTXC` for Regular MN or `40,000 KTXC` for Evo Node) safely in your local Qt wallet and run a wallet-free VPS node (`disablewallet=1`).
- Open only **P2P port `34567/tcp`** on the VPS firewall; keep RPC port `34568` bound to `127.0.0.1`.
- **Important**: Do **not** set `maxmempool` below the default (300 MB) on a masternode, or Dash Core v24's InstantSend relay check will refuse to start.
- Enable **Settings → Options → Display → Show Masternodes Tab** in `kotax-qt.exe` to register via the GUI wizard.

---

## Build from Source

Build guides inherited from Dash Core are available in [./doc/](./doc/):

- **Linux**: [./doc/build-unix.md](./doc/build-unix.md)
- **Windows**: [./doc/build-windows.md](./doc/build-windows.md)
- **macOS**: [./doc/build-osx.md](./doc/build-osx.md)

### Automated Testing

Unit tests can be run with `make check`. Regression and integration tests are located in [/test](/test) (`test/functional/test_runner.py`).

---

## License

KotaX Core is released under the terms of the MIT license. See [COPYING](COPYING) or https://opensource.org/licenses/MIT.
