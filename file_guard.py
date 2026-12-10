"""File Guard: make and verify SHA-256 records for one selected local file."""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat

LIMIT=32*1024*1024

def read_file(path, cap):
    if Path(path).is_symlink():
        raise ValueError("Select a regular local file, not a symbolic link.")
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NONBLOCK",0)|getattr(os,"O_NOFOLLOW",0))
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size>cap:
            raise ValueError("Select a regular file within the size limit.")
        data=stream.read(cap+1)
        if len(data)>cap:
            raise ValueError("File exceeds the size limit.")
        return data

def record(path):
    data=read_file(path,LIMIT)
    return {"format":"file-guard-v1","bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}

def compare(path, manifest):
    expected=json.loads(read_file(manifest,4096))
    if not isinstance(expected,dict) or expected.get("format")!="file-guard-v1" or type(expected.get("bytes")) is not int or not 0<=expected["bytes"]<=LIMIT:
        raise ValueError("Invalid File Guard manifest.")
    signature=expected.get("sha256")
    if not isinstance(signature,str) or len(signature)!=64 or any(c not in "0123456789abcdef" for c in signature):
        raise ValueError("Invalid File Guard digest.")
    actual=record(path)
    return {"matches":actual["bytes"]==expected["bytes"] and hmac.compare_digest(actual["sha256"],signature),
            "expected_sha256":signature,"actual_sha256":actual["sha256"]}

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    sub=cli.add_subparsers(dest="mode",required=True)
    a=sub.add_parser("record");a.add_argument("file")
    b=sub.add_parser("verify");b.add_argument("file");b.add_argument("manifest")
    x=cli.parse_args()
    try:
        result=record(x.file) if x.mode=="record" else compare(x.file,x.manifest)
    except (ValueError,OSError):
        cli.exit(2,"Could not read file or manifest. Check format and size.\n")
    print(json.dumps(result,indent=2))
    return 0 if result.get("matches",True) else 1

if __name__=="__main__":
    raise SystemExit(main())
