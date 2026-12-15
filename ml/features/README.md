# guardurl-features

- **Purpose:** Pure, vectorized, offline lexical URL feature extraction package shared between Phase 2 training/ONNX export and Phase 3 `inference-service`.
- **Owner Phase:** Phase 2 (Data & ML core)
- **Tech:** Python 3.11+, NumPy, Pandas, `tldextract` (strictly offline PSL via `suffix_list_urls=()`, zero runtime network calls)
- **Status:** Implemented in Phase 2 (`FEATURE_VERSION = "1.0.0"`, 25 fixed-order `float32` lexical features).

## Usage

```python
from guardurl_features import FEATURE_VERSION, FEATURE_NAMES, extract

X = extract(["https://example.com/login?next=1"])  # shape (1, 25), dtype float32
df = extract(["https://example.com/login?next=1"], as_dataframe=True)
```
