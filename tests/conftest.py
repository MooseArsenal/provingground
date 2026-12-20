import os
import tempfile

# Point the store at a throwaway directory before the app module is imported.
_tmp = tempfile.mkdtemp(prefix="pg-test-")
os.environ["PROVINGGROUND_DATA_DIR"] = _tmp
os.environ.pop("PROVINGGROUND_ACCESS_TOKEN", None)
