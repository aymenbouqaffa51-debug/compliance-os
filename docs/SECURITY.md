# Security operations baseline

## Upload malware scanning

Evidence, avatar and bank-transfer receipt uploads share `backend/app/storage.py::store_upload`. In production that path defaults to `COMPLIANCE_AV_SCAN_MODE=required` and sends received bytes to a private ClamAV-compatible INSTREAM endpoint before writing the object. `COMPLIANCE_AV_SCANNER_HOST` and `COMPLIANCE_AV_SCANNER_PORT` are required deployment inputs. Scanner unavailability, an invalid response or a malware verdict prevents the write. Local development may use `COMPLIANCE_AV_SCAN_MODE=off`; the deployment validator rejects that setting for production. Keep the endpoint private, monitor signature freshness and capacity, and include the scanner's provider and processing region in the privacy/subprocessor inventory where applicable.
