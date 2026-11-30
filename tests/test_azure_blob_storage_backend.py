"""Azure Blob backend uses managed identity and preserves content metadata."""
import sys
import types

from backend.app import storage


def test_azure_blob_backend_roundtrip_uses_managed_identity(monkeypatch):
    calls = {}
    class Credential:
        def __init__(self, managed_identity_client_id=None):
            calls["client_id"] = managed_identity_client_id
    class ContentSettings:
        def __init__(self, content_type): self.content_type = content_type
    class Blob:
        def __init__(self): self.data = b""
        def upload_blob(self, data, overwrite, content_settings):
            calls["upload"] = (overwrite, content_settings.content_type); self.data = data
        def download_blob(self):
            return types.SimpleNamespace(readall=lambda: self.data)
        def delete_blob(self, delete_snapshots): calls["deleted"] = delete_snapshots
    blob = Blob()
    class Container:
        def exists(self): return True
        def get_blob_client(self, key): calls["key"] = key; return blob
    class BlobServiceClient:
        def __init__(self, account_url, credential): calls["url"] = account_url
        def get_container_client(self, name): calls["container"] = name; return Container()
    identity = types.ModuleType("azure.identity"); identity.DefaultAzureCredential = Credential
    blobmod = types.ModuleType("azure.storage.blob"); blobmod.BlobServiceClient = BlobServiceClient; blobmod.ContentSettings = ContentSettings
    azure = types.ModuleType("azure"); azure.__path__ = []
    azure_storage = types.ModuleType("azure.storage"); azure_storage.__path__ = []
    monkeypatch.setitem(sys.modules, "azure", azure)
    monkeypatch.setitem(sys.modules, "azure.identity", identity)
    monkeypatch.setitem(sys.modules, "azure.storage", azure_storage)
    monkeypatch.setitem(sys.modules, "azure.storage.blob", blobmod)
    backend = storage.AzureBlobBackend("https://acct.blob.core.windows.net", "evidence", "mi-client")
    backend.put("tenant/billing/receipt.pdf", b"%PDF-", "application/pdf")
    assert backend.get("tenant/billing/receipt.pdf") == b"%PDF-"
    backend.delete("tenant/billing/receipt.pdf")
    assert calls == {"client_id":"mi-client", "url":"https://acct.blob.core.windows.net", "container":"evidence", "key":"tenant/billing/receipt.pdf", "upload":(True,"application/pdf"), "deleted":"include"}
