# PhishGuard — open dataset and Frozen B recovery

## Dataset candidates

| Dataset | Availability and contents | Assessment |
|---|---|---|
| [Mendeley Phishing Websites Dataset (2021), DOI 10.17632/n96ncsr5g4.1](https://data.mendeley.com/datasets/n96ncsr5g4/1) | CC BY 4.0; 50,000 legitimate and 30,000 phishing observations; URL, HTML mapping and webpage download date | Best newly identified public alternative for exploratory development. Positive sources extend from December 2020 to October 2021. Independent label maturity, historical overlap and per-window group support are unverified. The official metadata listing is accessible, but the index download encountered a browser verification challenge. |
| [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) | CC BY 4.0; 498,255 training and 168,060 test observations; paired URL, HTML, date and label | Best recent direct-access alternative for exploratory development, but prior PhishGuard research used the training release and the date field denotes collection. Historical/pretrained overlap must be resolved before any independent claim. |
| [CompPhish V4](https://data.mendeley.com/datasets/fmbs4kp9wz/4) | Public paired URL and HTML, 15,358 observations | Prior project overlap and insufficient known independent positive support. |
| [WikiPhish](https://www.hornetsecurity.com/en/wikiphish/) | 110,606 paired observations | Promising diversity, but publisher requires contact for access. |
| [PILWD-134K](https://www.sciencedirect.com/science/article/pii/S0957417422012301) | 133,928 pages collected in 2019–2020; URL and HTML among the artifacts | Potential historical comparison. Current direct archive access and row-level label maturity remain unverified. |

The Mendeley listing exposes an index file of 10,211,200 bytes with SHA-256 3de752bb74332c8f2c01cbc1355b6eda0e2a6d5bcf9a87fddf9b26b5bc8f1ccc. A download attempt encountered the publisher's web verification page; no index or archived HTML payload was acquired.

None of the open alternatives established all Coverage 1 Repair enrollment requirements on accessible evidence.

## GitHub recovery

Checked all five remote branches, tags, releases and every reachable historical blob. The repository had seven reachable commits, 353 distinct reachable blobs, and no published releases or tags. No Frozen B model or runtime pin matched any of those blobs.

The older branches contain a legacy LightGBM URL-only model with 22 features and MiniLM tokenizer metadata. This differs from the Frozen B multimodal reference.

Four missing locked source references were recovered under their original paths from byte-identical Git blobs:

- research/deployment1/benchmarks/build.json
- research/deployment1/extension/scope.js
- research/phase4adq/metrics_dq.py
- research/phase4adq/semantic.py

These are untracked local recoveries. After recovery, 54 of the 101 locked paths match, 46 are missing and one existing projector has a mismatched checksum. No tracked source was modified.

## Public upstream model recovery

Downloaded and SHA-256 verified 11 of the 19 reference artifacts in research/run1p/public-pins.json. They are local files in PhishGuard-public-model-recovery alongside recovery-manifest.json.

| Original public repository | Recovered artifacts |
|---|---|
| [thenlper/gte-small, MIT](https://huggingface.co/thenlper/gte-small/tree/17e1f347d17fe144873b1201da91788898c639cd) | Configuration, tokenizer, weights |
| [CrabInHoney/urlbert-tiny-v6, Apache 2.0](https://huggingface.co/CrabInHoney/urlbert-tiny-v6/tree/020744435b3be870dabb2bba0b41237bea69b84b) | Encoder, ealvaradob phishing head, tokenizer |
| [CrabInHoney/urlbert-tiny-v4-phishing-classifier, Apache 2.0](https://huggingface.co/CrabInHoney/urlbert-tiny-v4-phishing-classifier/tree/fd962a5cd04e20ceed46aa8a6e31a2b40d4c8916) | Encoder and tokenizer |
| [onnxruntime-web 1.22.0](https://www.npmjs.com/package/onnxruntime-web/v/1.22.0) | WASM binary and two JavaScript runtime files |

All 11 recovered byte sequences match the existing project size and SHA-256 pins. These files were downloaded without executing model code.

Eight reference artifacts remain unavailable: C1, DQ2, F-tree, coef.bin, idf.bin, rules.json, v4.onnx and v6.onnx. The missing ONNX graphs are project-specific exports. Public pretrained upstream weights can support independently reviewed reconstruction, but do not supply the project-trained heads or fitted C1 parameters.

## Research status

Compact's three v6 upstream files and Plain's numerical implementation are available locally. The registered experiment still requires eligible signed inventories, authentic Frozen B project artifacts and the original reviewed lock inputs. No classifier was trained or evaluated.

If the original project assets cannot be recovered, a separately registered open-data exploratory experiment could compare Plain with Compact on the same grouped and temporally separated data, measuring the same quality and resource targets. A new reference would need a distinct identity and its own evaluation.
