SHELL := /usr/bin/env bash
PYTEST ?= pytest

.PHONY: apply-m1 verify-airgap teardown-m1 apply-m2 test-cpp test-m2 verify-m2 apply-m3 verify-m3 benchmark-m3 apply-m4 verify-m4 evidence-m4 apply-m5 verify-m5 verify-all help

help:
	@echo "Air-Gapped Build Factory — Targets"
	@echo "  make apply-m1       Apply Milestone 1 namespaces, zero-egress NetworkPolicies, and storage PVCs"
	@echo "  make verify-airgap  Run automated negative-egress & positive intra-enclave proof test"
	@echo "  make teardown-m1    Remove Milestone 1 namespaces and policies"
	@echo "  make apply-m2       Deploy Milestone 2 low-side Gitea and Actions runner"
	@echo "  make test-m2        Run Python + C++ unit tests for cds-guard, autonomy-nav, and triage-agent"
	@echo "  make verify-m2      Build a signed CDS bundle and verify PASS + tamper REJECT via cds-guard"
	@echo "  make apply-m3       Deploy Milestone 3 high-side offline Gitea, Zot OCI registry, and package mirror"
	@echo "  make verify-m3      Run 100% offline ephemeral CI + HIL/SITL validation inside high-side"
	@echo "  make benchmark-m3   Run cold vs. warm offline build latency benchmark"
	@echo "  make apply-m4       Apply Milestone 4 Grafana dashboard & Kyverno STIG/Cosign policies"
	@echo "  make verify-m4      Run Kyverno admission proof (3 rejections + 1 pass) and generate HDF/CKL evidence"
	@echo "  make apply-m5       Apply Milestone 5 air-gapped LLM inference NetworkPolicy and Service"
	@echo "  make verify-m5      Run 3 injected failure modes against local GPU Ollama inside high-side"
	@echo "  make verify-all     Run full end-to-end verification suite (Milestones 1-5)"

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

test-cpp:
	@TMP_CPP=$$(mktemp -d); \
	trap 'rm -rf "$$TMP_CPP"' EXIT; \
	g++ -std=c++17 -Wall -Wextra -Iworkloads/autonomy-nav/cpp/src \
	  workloads/autonomy-nav/cpp/src/waypoint_filter.cpp \
	  workloads/autonomy-nav/cpp/tests/test_waypoint_filter.cpp \
	  -o "$$TMP_CPP/test_waypoint_filter" && "$$TMP_CPP/test_waypoint_filter"

test-m2: test-cpp
	PYTHONPATH=cds-guard:workloads/autonomy-nav/python:triage-agent $(PYTEST) -q cds-guard/tests workloads/autonomy-nav/python/tests triage-agent/tests

verify-m2: test-m2
	./scripts/verify-cds-gate.sh

apply-m3:
	kubectl apply -f infrastructure/high-side/gitea.yaml
	kubectl apply -f infrastructure/high-side/zot-registry.yaml
	kubectl apply -f infrastructure/high-side/package-mirror.yaml

verify-m3:
	./scripts/run-high-side-rebuild.sh

benchmark-m3:
	./scripts/benchmark-high-side-build.sh

apply-m4:
	kubectl apply -f infrastructure/observability/grafana-dashboard-cm.yaml
	kubectl apply -f infrastructure/compliance/kyverno-policies/

evidence-m4:
	./scripts/generate-compliance-evidence.sh /tmp/compliance-evidence

verify-m4:
	./scripts/verify-kyverno.sh
	./scripts/generate-compliance-evidence.sh /tmp/compliance-evidence

apply-m5:
	kubectl apply -f infrastructure/high-side/llm-inference.yaml

verify-m5:
	./scripts/verify-triage-agent.sh

verify-all: verify-airgap verify-m2 verify-m3 verify-m4 verify-m5
	@echo "✅ All 5 Milestones (M1-M5) verified end-to-end."
