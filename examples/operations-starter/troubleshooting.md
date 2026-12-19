# Troubleshooting · Fehlerbehebung

| Signal | English | Deutsch |
|---|---|---|
| `OPS_ERROR` (exit 2) | Check file permissions, required TOML keys, positive retention days and the full expected commit SHA. Do not paste credentials into support requests. | Dateiberechtigungen, erforderliche TOML-Schlüssel, positive Aufbewahrungsfristen und den vollständigen erwarteten Commit-SHA prüfen. Keine Zugangsdaten in Support-Anfragen kopieren. |
| `core_health: UNREACHABLE` (exit 1) | Verify the approved service origin and connectivity. Redirects are not followed. | Freigegebene Dienstadresse und Erreichbarkeit prüfen. Weiterleitungen werden nicht verfolgt. |
| `core_health: INVALID_RESPONSE` | Check that the selected origin serves the Core `/health` endpoint and is not an unrelated proxy response. | Prüfen, ob die Dienstadresse den Core-Endpunkt `/health` liefert und nicht etwa eine fremde Proxy-Antwort. |
| `build_revision: MISMATCH` (exit 1) | Check the build provenance against the rollout record; do not replace the expected SHA just to pass. | Build-Herkunft mit dem Rollout-Protokoll abgleichen. Den erwarteten SHA nicht bloß zum Bestehen der Prüfung ändern. |
| `database: UNREACHABLE` (exit 1) | With the explicit probe enabled, inspect the approved libpq service configuration, network, and read-only access. The helper suppresses DB errors that could expose credentials. | Bei aktivierter Prüfung die freigegebene libpq-Konfiguration, Netzwerkverbindung und Leserechte prüfen. Das Hilfsprogramm unterdrückt DB-Fehler, die Zugangsdaten enthalten könnten. |
| Transfer comparison fails | Stop the import. Re-obtain the transfer and separately trusted manifest digest from the source. | Import stoppen. Übertragung und separat vertrauenswürdigen Manifest-Digest erneut aus der Quelle beziehen. |
| Signed audit export fails | Keep the original unchanged. Confirm the trusted key, any supported validity window, and export format with the issuer. | Original unverändert lassen. Vertrauenswürdigen Schlüssel, gegebenenfalls Gültigkeitszeitraum und Exportformat mit dem Aussteller klären. |
