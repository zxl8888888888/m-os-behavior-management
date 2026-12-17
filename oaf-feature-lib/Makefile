PYTHON ?= python3
CC ?= cc

.PHONY: build verify check c-check clean

build:
	$(PYTHON) tools/build.py

verify:
	$(PYTHON) tools/verify.py

c-check:
	$(CC) -O2 -o tests/feature_check tests/feature_check.c
	./tests/feature_check dist/feature.bin

check: verify c-check

clean:
	rm -f tests/feature_check
