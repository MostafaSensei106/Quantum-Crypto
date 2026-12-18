"""Deterministic archive of the exact analysis code accompanying a dataset."""
import gzip
import hashlib
import io
from pathlib import Path
import tarfile


def archive_analysis(destination):
    directory = Path(__file__).resolve().parent
    paths = sorted(directory.glob('*.py')) + [directory/'requirements.txt',directory/'README.md']
    destination.parent.mkdir(parents=True,exist_ok=True)
    fingerprints = {}
    with destination.open('wb') as raw, gzip.GzipFile(fileobj=raw,mode='wb',mtime=0,filename='') as compressed:
        with tarfile.open(fileobj=compressed,mode='w') as archive:
            for path in paths:
                data = path.read_bytes()
                name = 'tools/benchmarks/'+path.name
                fingerprints[name] = hashlib.sha256(data).hexdigest()
                item = tarfile.TarInfo(name)
                item.size,item.mode,item.mtime = len(data),0o644,0
                archive.addfile(item,io.BytesIO(data))
    return fingerprints
