# Local Lab QA & Scanner Benchmarking (OWASP Juice Shop)

SecScan AI ships an opt-in Docker Compose override (`docker-compose.lab.yml`) that runs **OWASP Juice Shop** behind a minimal Nginx proxy on the isolated `scanner-egress-net` network for reproducible local scanner benchmarking.

> **Security Invariant (INV-01):** `ALLOW_MOCK_TARGET_HOSTS` is strictly rejected at startup when `ENV != "development"`. Never deploy `docker-compose.lab.yml` or `seed_dev --with-lab` outside local development.

## Quick Start

1. **Start the full stack + OWASP Juice Shop lab:**
   ```bash
   make lab-up
   ```
   Juice Shop is exposed strictly on loopback at `http://127.0.0.1:3001` for browser inspection and reachable by `worker-scanner` at `http://juice-shop:8080`.

2. **Seed both `mock-target` and `juice-shop` as pre-verified dev domains:**
   ```bash
   make lab-seed
   ```

3. **Run an automated scan benchmark and inspect plugin/severity/check coverage:**
   ```bash
   make lab-benchmark
   # Or target the lightweight deterministic mock-target:
   python3 infra/scripts/benchmark_lab.py --hostname mock-target
   ```

4. **Tear down the lab and core stack cleanly:**
   ```bash
   make lab-down
   ```
