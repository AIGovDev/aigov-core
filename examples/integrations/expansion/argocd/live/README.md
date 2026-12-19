# Argo CD PostSync in a disposable Kind cluster

The GitHub workflow installs pinned Argo CD 3.6.7 and synchronizes one synthetic
ConfigMap from the exact public PR head. The existing `postsync.yml` and
`observer.py argo-kubernetes` run unmodified as an Argo CD hook. The fixture
checks the hook's reported revision against the actual Application status and
expected Git commit, reads the synthetic ConfigMap, and checks the hook's
named-Application read-only RBAC authorization with non-mutating API queries.

This is a null-business-effect fixture in the CI runner. The hook result is a
controller observation, not an image attestation, a proof of real external
work, or a recommendation to deploy Argo CD with these settings in production.
The runner deletes Kind at completion.
