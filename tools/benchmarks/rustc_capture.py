#!/usr/bin/env python3
"""Capture actual compiler flags, excluding unrelated environment variables."""
import fcntl
import json
import os
import sys

destination = os.environ.get('QC_RUSTC_LOG')
if destination:
    with open(destination, 'a') as target:
        fcntl.flock(target, fcntl.LOCK_EX)
        target.write(json.dumps(dict(argv=sys.argv[1:], cwd=os.getcwd(),
            environment={key:value for key,value in os.environ.items()
                         if key in ('RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','RUSTC_WORKSPACE_WRAPPER')
                         or key.startswith(('CARGO_PROFILE_', 'CARGO_TARGET_'))}))+'\n')
os.execvp(sys.argv[1], sys.argv[1:])
