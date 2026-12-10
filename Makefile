SHELL := /usr/bin/env bash
PYTEST ?= pytest

.PHONY: apply-m1 verify-airgap teardown-m1 apply-m2 test-m2 verify-m2 verify-all help

help:
	@echo "Air-Gapped Build Factory — Targets"
	@echo "  make apply-m1       Apply Milestone 1 namespaces, zero-egress NetworkPolicies, and storage PVCs"
	@echo "  make verify-airgap  Run automated negative-egress & positive intra-enclave proof test"
	@echo "  make teardown-m1    Remove Milestone 1 namespaces and policies"
	@echo "  make apply-m2       Deploy Milestone 2 low-side Gitea and Actions runner"
	@echo "  make test-m2        Run Python + C++ unit tests for cds-guard and autonomy-nav"
	@echo "  make verify-m2      Build a signed CDS bundle and verify PASS + tamper REJECT via cds-guard"
	@echo "  make verify-all     Run full end-to-end verification suite"

apply-m1:
	kubectl apply -f infrastructure/namespaces/namespaces.yaml
	kubectl apply -f infrastructure/namespaces/high-side-networkpolicy.yaml
	kubectl apply -f infrastructure/namespaces/storage.yaml

verify-airgap:
	./scripts/verify-airgap.sh

teardown-m1:
	kubectl delete -f infrastructure/namespaces/storage.yaml --ignore-not-found
	kubectl delete -f infrastructure/namespaces/high-side-networkpolicy.yaml --ignore-not-found
	kubectl delete -f infrastructure/namespaces/namespaces.yaml --ignore-not-found

apply-m2:
	kubectl apply -f infrastructure/low-side/gitea.yaml
	kubectl apply -f infrastructure/low-side/act-runner.yaml

test-m2:
	PYTHONPATH=cds-guard:workloads/autonomy-nav/python $(PYTEST) -q cds-guard/tests workloads/autonomy-nav/python/tests

verify-m2: test-m2
	@set -euo pipefail; \
	TMP_DIR=$$(mktemp -d); \
	trap 'rm -rf "$$TMP_DIR"' EXIT; \
	./scripts/build-cds-bundle.sh --output-dir "$$TMP_DIR/bundle" --key-dir "$$TMP_DIR/keys" --sig-backend openssl; \
	PYTHONPATH=cds-guard python3 -m cds_guard verify \
	  --bundle-dir "$$TMP_DIR/bundle" \
	  --public-key "$$TMP_DIR/keys/cds.pub" \
	  --audit-log "$$TMP_DIR/audit.jsonl" \
	  --promote-dir "$$TMP_DIR/high-side-ingest" \
	  --sig-backend openssl; \
	echo "tampered" >> "$$TMP_DIR/bundle/repo.bundle"; \
	if PYTHONPATH=cds-guard python3 -m cds_guard verify \
	  --bundle-dir "$$TMP_DIR/bundle" \
	  --public-key "$$TMP_DIR/keys/cds.pub" \
	  --audit-log "$$TMP_DIR/audit.jsonl" \
	  --sig-backend openssl; then \
	  echo "FAIL: tampered bundle should have been rejected!"; exit 1; \
	else \
	  echo "✅ Tampered bundle rejected as expected (audit log entries: $$(wc -l < "$$TMP_DIR/audit.jsonl"))"; \
	fi

verify-all: verify-airgap verify-m2
	@echo "✅ Milestones 1-2 verification complete."
