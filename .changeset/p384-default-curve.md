---
"evervault-go": major
---

Encrypt with P-384 by default. Before, the client always encrypted with P-256. `Config` has a new `Curve` field. `MakeConfig` sets it to `DefaultCurve` (`CurveP384`), and the client also uses P-384 when the field is empty. Values encrypted with P-384 have a different version segment, and their ephemeral key is 22 characters longer (66 base64 characters, not 44). To keep the earlier output, set `config.Curve = evervault.CurveP256`. Values that you encrypted before still decrypt. `MakeClient` and `MakeCustomClient` now return `ErrUnsupportedCurve` for an unsupported curve, and `ErrMissingCurveKey` when the app's keys do not include a key for the curve.
