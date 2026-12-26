"""Exercise the guest exporter with an in-memory Docker archive transport."""
import io
import json
from pathlib import Path
import sys
import tarfile
from types import SimpleNamespace

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).parents[1] / "assets/benchmarks"))
from asb_guest import export_agent_artifacts_optional_identity

source, destination, receipt_file, mode = map(Path, sys.argv[1:])
metadata = json.loads(receipt_file.read_text())


class Container:
    def get_archive(self, path, chunk_size, encode_stream):
        name = Path(path).name
        data = (source / name).read_bytes()
        if str(mode) == "partial":
            data = data[:-1]
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        archive = stream.getvalue()
        return iter(archive[i:i + 97] for i in range(0, len(archive), 97)), {"name": name}


task = SimpleNamespace(workspace=SimpleNamespace(container=Container()))
export_agent_artifacts_optional_identity(task, str(destination), metadata)
print(json.dumps(metadata))
