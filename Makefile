# Short commands for the audit and mitigation playbooks.
# Run "make" or "make help" to list them.
#
# Site settings go in config.mk (git-ignored). Copy config.mk.example to start.

-include config.mk

INVENTORY  ?= inventory/hosts
VAULT_ARGS ?=
TARGET     ?=
LIMIT      ?=
FLAGS      ?=
PORT       ?= 8765
BIND       ?= 127.0.0.1

AP  = ansible-playbook -i $(INVENTORY) $(VAULT_ARGS)
# --limit also limits the localhost plays (report, firewalls), so add localhost back.
COMMA := ,
LIM = $(if $(LIMIT),--limit '$(LIMIT)$(COMMA)localhost')
EV  = $(if $(TARGET),-e 'target_hosts=$(TARGET)') $(if $(FLAGS),-e '$(FLAGS)')

.DEFAULT_GOAL := help
.PHONY: help audit report serve plan fix lint dsa-hosts

help: ## Show this list
	@echo "Usage: make <target> [LIMIT=host,host] [FLAGS='flag=true ...'] [TARGET='all:!group']"
	@echo
	@awk -F':.*## ' '/^[a-z-]+:.*## /{printf "  %-10s %s\n", $$1, $$2}' $(MAKEFILE_LIST)
	@echo
	@echo "Examples:"
	@echo "  make audit"
	@echo "  make plan LIMIT=host1.example.com"
	@echo "  make fix  LIMIT=host1.example.com"
	@echo "  make fix  LIMIT=host1.example.com FLAGS='rekey_host_keys=true deploy_sshd_dropin=true'"
	@echo
	@echo "Mitigation flags: rekey_host_keys deploy_sshd_dropin restrict_client_key_algos"
	@echo "  remove_ed25519_host_key apply_crypto_policy update_openssl_config"
	@echo "  regenerate_self_signed mitigate_pfsense mitigate_opnsense"

audit: ## Read-only audit, writes web/data/crypto_audit_report.json
	$(AP) tasks/crypto_audit.yml $(LIM) $(EV)

report: ## Build web/crypto_audit_report.html from the last audit
	python3 -I scripts/render_report.py

serve: report ## Serve the HTML report (PORT=8765, BIND=127.0.0.1)
	@mkdir -p web/public && cp web/crypto_audit_report.html web/public/index.html
	@echo "http://$(if $(filter 0.0.0.0,$(BIND)),<this-host>,$(BIND)):$(PORT)/   (Ctrl-C to stop)"
	python3 -I -m http.server $(PORT) --bind $(BIND) --directory web/public

plan: ## Dry run of the mitigation (--check --diff). Changes nothing
	$(AP) tasks/crypto_mitigate.yml --check --diff $(LIM) $(EV)

fix: ## Apply the mitigation. Default: remove DSA host keys only
	$(AP) tasks/crypto_mitigate.yml $(LIM) $(EV)

lint: ## Syntax-check both playbooks
	$(AP) tasks/crypto_audit.yml --syntax-check
	$(AP) tasks/crypto_mitigate.yml --syntax-check

dsa-hosts: ## List hosts the last audit found with a DSA host key
	@python3 -I -c "import json; r=json.load(open('web/data/crypto_audit_report.json')); print(','.join(sorted(h['hostname'] for h in r['hosts'] if any(f['type']=='ssh_host_key' and f['severity']=='critical' for f in h['findings']))) or 'none')"
