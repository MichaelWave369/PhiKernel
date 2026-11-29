.PHONY: install test help native-test native-build

install:
	python -m pip install -e .[dev]

test:
	python -m pytest

help:
	phik --help

native-test:
	cargo +1.91.1 test --manifest-path native/Cargo.toml --locked --offline --lib --target x86_64-unknown-linux-gnu
	python -m unittest discover -s native/tests -v

native-build:
	python native/tools/build.py --check-reproducible
