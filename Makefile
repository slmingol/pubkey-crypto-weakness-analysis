# Short commands for the audit and mitigation playbooks.
# Run "make" or "make help" to list them.
#
# Site settings go in config.mk (git-ignored). Copy config.mk.example to start.
# Colors: automatic on a terminal. NO_COLOR=1 or COLOR=never turns them off.
# COLOR=always forces them on.

-include config.mk

# Use the tools from .venv when "make setup" has made it.
ifneq ($(wildcard .venv/bin/ansible-playbook),)
  export PATH := $(CURDIR)/.venv/bin:$(PATH)
endif

INVENTORY  ?= inventory/hosts
VAULT_ARGS ?=
TARGET     ?=
LIMIT      ?=
FLAGS      ?=
PORT       ?= 8765
BIND       ?= *
COLOR      ?= auto
# The settings that got the fleet to zero findings. Override in config.mk.
# Drop remove_classical_kex if a client can only do NIST or DH key exchange,
# and then run "make verify VERIFY_ARGS=--keep-classical-kex".
HARDEN_FLAGS ?= rekey_host_keys=true deploy_sshd_dropin=true remove_ed25519_host_key=true remove_classical_kex=true
VERIFY_ARGS  ?=
# A file with PFSENSE_HOST= and PFSENSE_API_SECRET= lines. Turns on the pfSense audit.
PFSENSE_ENV  ?=
OPNSENSE_ENV ?=

# ── colors ────────────────────────────────────────────────────────────────────
ifeq ($(COLOR),always)
  USE_COLOR := 1
else ifeq ($(COLOR),never)
  USE_COLOR :=
else
  USE_COLOR := $(if $(NO_COLOR),,$(shell [ -t 2 ] && echo 1))
endif

ifneq ($(USE_COLOR),)
  BOLD    := \033[1m
  DIM     := \033[2m
  ULINE   := \033[4m
  RESET   := \033[0m
  RED     := \033[31m
  GREEN   := \033[32m
  YELLOW  := \033[33m
  BLUE    := \033[34m
  MAGENTA := \033[35m
  CYAN    := \033[36m
endif

# $(call step,Title,command text shown dimmed)
step = @printf '\n$(BOLD)$(CYAN)▶ %s$(RESET)\n$(DIM)  $$ %s$(RESET)\n\n' '$(1)' '$(subst ','\'',$(2))'
ok   = { printf '\n$(BOLD)$(GREEN)✔ $(1)$(RESET)\n'; }
fail = { printf '\n$(BOLD)$(RED)✖ $(1) failed$(RESET)\n'; exit 1; }

# ── commands ──────────────────────────────────────────────────────────────────
AP  = ansible-playbook -i $(INVENTORY) $(VAULT_ARGS) $(if $(PFSENSE_ENV),-e 'pfsense_env_file=$(PFSENSE_ENV)') $(if $(OPNSENSE_ENV),-e 'opnsense_env_file=$(OPNSENSE_ENV)')
# --limit also limits the localhost plays (report, firewalls), so add localhost back.
# A comma list ("a,b") joins with a comma. A pattern with ":" ("all:!a") joins with ":".
COMMA := ,
LIMSEP = $(if $(findstring :,$(LIMIT)),:,$(COMMA))
LIM = $(if $(LIMIT),--limit 'localhost$(LIMSEP)$(LIMIT)')
EV  = $(if $(TARGET),-e 'target_hosts=$(TARGET)') $(if $(FLAGS),-e '$(FLAGS)')

AUDIT_CMD = $(AP) tasks/crypto_audit.yml $(LIM) $(EV)
PLAN_CMD  = $(AP) tasks/crypto_mitigate.yml --check --diff $(LIM) $(EV)
FIX_CMD   = $(AP) tasks/crypto_mitigate.yml $(LIM) $(EV)
HARDEN_CMD = $(AP) tasks/crypto_mitigate.yml $(LIM) $(if $(TARGET),-e 'target_hosts=$(TARGET)') -e '$(HARDEN_FLAGS)' $(if $(FLAGS),-e '$(FLAGS)')
VERIFY_PAT = $(if $(LIMIT),$(LIMIT),$(if $(TARGET),$(TARGET),all))

.DEFAULT_GOAL := help
.PHONY: help setup audit report serve plan fix harden harden-plan verify lint dsa-hosts

##@ Audit
audit: ## Read-only audit. Writes web/data/crypto_audit_report.json
	$(call step,Audit,$(AUDIT_CMD))
	@$(AUDIT_CMD) && $(call ok,Audit complete. Next: make report) || $(call fail,Audit)

report: ## Build web/crypto_audit_report.html from the last audit
	$(call step,Report,python3 -I scripts/render_report.py)
	@python3 -I scripts/render_report.py && mkdir -p web/public && cp web/crypto_audit_report.html web/public/index.html && $(call ok,Report built. A running make serve shows it now) || $(call fail,Report)

serve: report ## Serve the HTML report on all addresses, IPv4 and IPv6 (PORT=8765 BIND='*')
	@mkdir -p web/public && cp web/crypto_audit_report.html web/public/index.html
	@printf '$(BOLD)$(CYAN)▶ Serving$(RESET)\n'
	@python3 -I scripts/serve_report.py --bind '$(BIND)' --port $(PORT) --directory web/public

dsa-hosts: ## List hosts the last audit found with a DSA host key
	@python3 -I -c "import json; r=json.load(open('web/data/crypto_audit_report.json')); print(','.join(sorted(h['hostname'] for h in r['hosts'] if any(f['type']=='ssh_host_key' and f['severity']=='critical' for f in h['findings']))) or 'none')"

verify: ## Handshake each host and list anything it still offers that it should not
	$(call step,Verify,handshake every host and list anything still offered)
	@names=$$(ansible '$(VERIFY_PAT)' -i $(INVENTORY) $(VAULT_ARGS) --list-hosts 2>/dev/null | tail -n +2 | tr -d ' '); \
	  ansible-inventory -i $(INVENTORY) $(VAULT_ARGS) --list 2>/dev/null | python3 -I scripts/verify_offers.py $(VERIFY_ARGS) $$names \
	  && $(call ok,Every host offers only what it should) || $(call fail,Verify)

##@ Mitigate
plan: ## Dry run of the mitigation (--check --diff). Changes nothing
	$(call step,Plan (dry run),$(PLAN_CMD))
	@$(PLAN_CMD) && $(call ok,Dry run complete. Nothing changed. Next: make fix) || $(call fail,Plan)

fix: ## Apply the mitigation. Default: remove DSA host keys only
	@printf '$(YELLOW)⚠  This changes hosts. Run "make plan" first.$(RESET)\n'
	$(call step,Fix,$(FIX_CMD))
	@$(FIX_CMD) && $(call ok,Fix applied. Next: make audit) || $(call fail,Fix)

harden-plan: ## Dry run of "harden" (the full flag set). Changes nothing
	$(call step,Harden plan (dry run),$(HARDEN_CMD) --check --diff)
	@$(HARDEN_CMD) --check --diff && $(call ok,Dry run complete. Nothing changed) || $(call fail,Harden plan)

harden: ## Apply the full hardening. Canary first: LIMIT=host, then make verify
	@printf '$(YELLOW)⚠  This changes hosts and restarts sshd. Do one host first: make harden LIMIT=<host>$(RESET)\n'
	$(call step,Harden,$(HARDEN_CMD))
	@$(HARDEN_CMD) && $(call ok,Hardened. Next: make verify) || $(call fail,Harden)

##@ Utilities
setup: ## Make .venv and install ansible-core (see requirements.txt)
	$(call step,Setup,python3 -m venv .venv && .venv/bin/pip install -r requirements.txt)
	@for t in python3 ssh ssh-keyscan; do command -v $$t >/dev/null || { printf '$(RED)✖ missing tool: %s$(RESET)\n' $$t; exit 1; }; done
	@python3 -m venv .venv && .venv/bin/pip install --quiet --upgrade pip && .venv/bin/pip install --quiet -r requirements.txt \
	  && printf '\n' && .venv/bin/ansible --version | head -1 && $(call ok,Ready. make commands now use .venv) || $(call fail,Setup)

lint: ## Syntax-check both playbooks
	$(call step,Lint,ansible-playbook --syntax-check tasks/*.yml)
	@$(AP) tasks/crypto_audit.yml --syntax-check >/dev/null && $(AP) tasks/crypto_mitigate.yml --syntax-check >/dev/null \
	  && $(call ok,Both playbooks parse) || $(call fail,Lint)

help: ## Show this list
	@printf '\n'
	@printf '  $(BOLD)$(MAGENTA)╭──────────────────────────────────────────────────────╮$(RESET)\n'
	@printf '  $(BOLD)$(MAGENTA)│$(RESET)  $(BOLD)Public-key crypto audit$(RESET)                             $(BOLD)$(MAGENTA)│$(RESET)\n'
	@printf '  $(BOLD)$(MAGENTA)│$(RESET)  $(DIM)Find and fix deprecated crypto · NIST 800-131A r3$(RESET)   $(BOLD)$(MAGENTA)│$(RESET)\n'
	@printf '  $(BOLD)$(MAGENTA)╰──────────────────────────────────────────────────────╯$(RESET)\n'
	@printf '\n  $(DIM)inventory$(RESET) $(INVENTORY)   $(DIM)target$(RESET) $(if $(TARGET),$(TARGET),all)\n'
	@printf '\n  $(BOLD)Usage$(RESET)  make $(CYAN)<target>$(RESET) $(DIM)[LIMIT=host,host] [FLAGS='"'"'flag=true ...'"'"'] [TARGET='"'"'all:!group'"'"']$(RESET)\n'
	@awk -v b='$(BOLD)' -v m='$(MAGENTA)' -v c='$(CYAN)' -v r='$(RESET)' ' \
	  /^##@ /{printf "\n  %s%s%s%s\n", b, m, substr($$0,5), r; next} \
	  /^[a-z-]+:.*## /{split($$0,a,":.*## "); printf "    %s%-12s%s %s\n", c, a[1], r, a[2]}' $(MAKEFILE_LIST)
	@printf '\n  $(BOLD)Rollout order$(RESET)\n'
	@printf '    1. make harden LIMIT=<canary host>   then   make verify LIMIT=<canary host>\n'
	@printf '    2. make harden LIMIT='"'"'all:!<last host>'"'"'   then   make verify\n'
	@printf '    3. the host you cannot lose last, then make audit\n'
	@printf '    $(DIM)Macs and hosts outside the inventory: sudo sh scripts/harden_macos.sh$(RESET)\n'
	@printf '\n  $(BOLD)Examples$(RESET)\n'
	@printf '    $(DIM)make$(RESET) audit\n'
	@printf '    $(DIM)make$(RESET) plan LIMIT=host1.example.com\n'
	@printf '    $(DIM)make$(RESET) fix  LIMIT=host1.example.com\n'
	@printf '    $(DIM)make$(RESET) fix  LIMIT=host1.example.com FLAGS='"'"'rekey_host_keys=true deploy_sshd_dropin=true'"'"'\n'
	@printf '\n  $(BOLD)Mitigation flags$(RESET)  $(DIM)(FLAGS=...)$(RESET)\n'
	@printf '    $(GREEN)rekey_host_keys$(RESET) $(GREEN)deploy_sshd_dropin$(RESET) $(GREEN)remove_ed25519_host_key$(RESET)\n'
	@printf '    $(GREEN)apply_crypto_policy$(RESET) $(GREEN)update_openssl_config$(RESET) $(GREEN)regenerate_self_signed$(RESET)\n'
	@printf '    $(YELLOW)restrict_client_key_algos$(RESET) $(DIM)blocks Ed25519 login keys$(RESET)\n'
	@printf '    $(RED)mitigate_pfsense$(RESET) $(RED)mitigate_opnsense$(RESET) $(DIM)renegotiate VPN tunnels$(RESET)\n\n'
