TF      := terraform -chdir=terraform
INV     := ansible/inventory/hosts.yml
# Path of the lab SSH private key (override: make provision KEY=~/.ssh/other)
KEY     ?= $(HOME)/.ssh/soc-lab

.PHONY: help init plan up secrets deps provision lockdown unlock tunnel attacker check destroy clean

help:
	@echo "make init       terraform init"
	@echo "make secrets    generate random passwords (ansible vault.yml)"
	@echo "make deps       install Ansible collections"
	@echo "make up         build the AWS infrastructure (terraform apply)"
	@echo "make provision  configure every host (ansible-playbook)"
	@echo "make lockdown   remove internet egress from the private hosts (use before attacking)"
	@echo "make unlock     restore internet egress (needed to re-provision)"
	@echo "make tunnel     SSH port-forwards: Splunk https://localhost:8000, Grafana https://localhost:3000"
	@echo "make attacker   open a shell on the attacker VM (through the gateway)"
	@echo "make check      pre-publish scan for secrets / personal data"
	@echo "make destroy    destroy EVERYTHING in AWS"
	@echo "make clean      delete local generated files (inventory, keys, certs, state backups)"

init:
	$(TF) init

plan:
	$(TF) plan

up:
	$(TF) apply

secrets:
	scripts/gen-secrets.sh

deps:
	cd ansible && ansible-galaxy collection install -r requirements.yml

provision:
	ssh-add $(KEY)
	cd ansible && ansible-playbook site.yml

lockdown:
	$(TF) apply -var egress_enabled=false

unlock:
	$(TF) apply -var egress_enabled=true

tunnel:
	scripts/tunnel.sh $(KEY)

attacker:
	scripts/attacker.sh $(KEY)

check:
	scripts/pre-publish-check.sh

destroy:
	$(TF) destroy

clean:
	rm -f $(INV) ansible/artifacts/kali-wg0.conf ansible/artifacts/gateway.pub
	rm -rf ansible/artifacts/pki
	rm -f ansible/group_vars/all/vault.yml
