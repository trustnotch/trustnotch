# trustnotch

Offline verifier for TrustNotch tamper-evident audit-log proofs (proof-format-v1).

No database, no network, no dependence on the TrustNotch server — verify any
bundle against trusted keys you supply.

```python
from trustnotch.verify import verify, load_pubkeys

trusted = load_pubkeys(json.loads(Path("pubkeys.json").read_text()))
result = verify(bundle, trusted)
```
