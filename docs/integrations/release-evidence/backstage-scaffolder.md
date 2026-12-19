# Backstage: scaffold release evidence ownership

**Use this when:** new services already start from a Backstage template and the
team wants a named owner and one reproducible evidence check on day one.

The [Backstage Software Templates guide](https://backstage.io/docs/features/software-templates/)
explains how scaffolding renders files and can optionally publish them. Keep
the first dry run separate from any action that creates a repository.

## Dry-run checklist

1. Register a `scaffolder.backstage.io/v1beta3` template in a disposable
   catalog. Begin with `fetch:template` and a synthetic owner plus environment.
2. Render a skeleton containing the service catalog descriptor, evidence
   configuration, a sample policy and a local test command. Check that the
   owner and deployment environment appear in the rendered output.
3. Run the generated test with the committed synthetic data. Exercise one
   missing required field and make sure the template refuses it or the test
   gives a clear error.
4. Only after an administrator approves the target and its permissions, attach
   a publishing action to the reviewed template. Keep signing keys,
   access tokens and customer identifiers out of the skeleton.

**One question for the operator:** What existing signal should the generated
test use first: a deployment observer, a signed export, or an approval record?
Pick one and state what it cannot prove. For example, an approval record does
not prove the target state changed.

A successful scaffolding run produces files. It does not apply the generated
policy to live services or register any actual approval. This guide makes no
claim about a hosted Backstage run.
