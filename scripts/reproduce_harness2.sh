#!/bin/sh
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 ARCHIVE EMPTY_OUTPUT_DIRECTORY" >&2
    exit 2
fi
archive=$(realpath "$1")
out=$2
printf '%s  %s\n' cac34a788b36bda093b86499ece65bd6333e27cea189b6d954a415432295d603 "$archive" | sha256sum -c -
mkdir "$out"
out=$(realpath "$out")
tar -xzf "$archive" -C "$out"
python3.12 -m venv "$out/venv"
cd "$out/harness2-6868817518876de8fd170c6a8354daca273b6191"
env -i PATH="$out/venv/bin:/usr/bin:/bin" "$out/venv/bin/python" -m unittest discover -s tests
env -i PATH="$out/venv/bin:/usr/bin:/bin" "$out/venv/bin/python" -m harness2.cli.demo --output "$out/demo" --k 2
cat "$out/demo/demo.json"
