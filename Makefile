.PHONY: install bootstrap deploy-hardened deploy-vulnerable deploy-all test outputs destroy-all

install:
	pip install -r requirements.txt

bootstrap:
	cdk bootstrap aws://$(shell aws sts get-caller-identity --query Account --output text)/us-west-2

deploy-hardened:
	cdk deploy HardenedDemo --require-approval never

deploy-vulnerable:
	cdk deploy VulnerableDemo --require-approval never

deploy-all:
	cdk deploy --all --require-approval never

test:
	python scripts/invoke_agents.py

outputs:
	aws cloudformation describe-stacks --stack-name HardenedDemo --query "Stacks[0].Outputs" --output table
	aws cloudformation describe-stacks --stack-name VulnerableDemo --query "Stacks[0].Outputs" --output table

destroy-all:
	cdk destroy --all --force
