# L2 end-to-end topology

This stack owns the local multi-cluster k3d topology for L2 end-to-end tests
(SDD D-TST-01) and the failure-scenario runner (D-TST-03). It reuses the
`llm-request-router` and `stargate-dev-auth` charts and adds the `l2-pool`
chart. It is a development aid, not a supported deployment.

## Build and test

Run from the repository root:

```sh
python3 -m unittest discover -s deploy/stacks/l2-e2e/tests
helm template t deploy/stacks/l2-e2e/charts/l2-pool --set clusterId=x --set modelName=m --set workerToken=t --set images.mockDynamo=a --set images.pylon=b --set stargate.seedAddress=http://192.0.2.1:50071 >/dev/null
```

The live checks are `python3 deploy/stacks/l2-e2e/scripts/l2.py up --auth projected --dyn-pool dynamo` then
`smoke` and `scenario list`; the L2 path runs a separate pool relay per pool (README, "The separate relay"), whose
images, feed certificates and issuer-registry identities `l2.py` builds and writes. `up --operators` deploys both pools
through the Pylon Operator and the Dynamo operator instead of the test chart (README, "Operator mode"). Read [README.md](README.md) first and follow the root local QA
safety rules before creating clusters.

Use plain ASCII. Keep tokens, keys, and `.state/` out of Git.
