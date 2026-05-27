import aws_cdk as cdk
from stacks.hardened_demo_stack import HardenedDemoStack
from stacks.vulnerable_demo_stack import VulnerableDemoStack

app = cdk.App()

env = cdk.Environment(account="535235272326", region="us-west-2")

HardenedDemoStack(app, "HardenedDemo", env=env)
VulnerableDemoStack(app, "VulnerableDemo", env=env)

app.synth()
