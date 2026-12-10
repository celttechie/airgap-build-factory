.PHONY: apply-m1 verify-airgap teardown-m1 verify-all help

help:
	@echo "Air-Gapped Build Factory — Targets"
	@echo "  make apply-m1       Apply Milestone 1 namespaces, zero-egress NetworkPolicies, and storage PVCs"
	@echo "  make verify-airgap  Run automated negative-egress & positive intra-enclave proof test"
	@echo "  make teardown-m1    Remove Milestone 1 namespaces and policies"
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

verify-all: verify-airgap
	@echo "Milestone 1 verification complete. Milestones 2-5 checks will be chained here as delivered."
