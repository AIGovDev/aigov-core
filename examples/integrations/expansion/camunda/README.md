# Camunda 8 approval and observation smoke

This example uses Camunda's real Zeebe process engine and v2 REST endpoints.
It deploys the current BPMN file into a fresh, **disposable local**
instance, completes a native user task, and checks the engine's recorded end
event and variable. The worker's readback is synthetic; it does not call an
AIGov or customer endpoint.

## Run

1. Download and unpack the [Camunda Zeebe 8.9.29 standalone distribution](https://github.com/camunda/camunda/releases/tag/8.9.29)
   into a throwaway location (Java 21). Use a sandbox or VM with no external
   network ingress, no production credentials, no port forwards and no other
   broker running. The profiles below deliberately enable unauthenticated
   local test API calls and must not be used in production.
2. In the extracted directory, run the launcher below. Camunda uses temporary
   local broker storage and its built-in in-memory H2 database. Check
   `GET http://127.0.0.1:18929/v2/topology` lists a healthy leader before
   running the test.
3. From the AIGov checkout in the same isolated environment, run
   `python3 examples/integrations/expansion/camunda/verify_live.py --port 18929 --disposable-local`
   (Python 3.10+). Stop the broker and remove the disposable workspace when
   done. Do not point the smoke at an existing or forwarded Camunda API.

```sh
scratch="$(mktemp -d)"
export SPRING_PROFILES_ACTIVE=operate,tasklist,broker,admin,consolidated-auth,rdbmsH2,insecure
export CAMUNDA_API_GRPC_ADDRESS=127.0.0.1 CAMUNDA_CLUSTER_NETWORK_HOST=127.0.0.1
export CAMUNDA_DATA_PRIMARYSTORAGE_DIRECTORY="$scratch"
export JAVA_OPTS="-Duser.home=$scratch -Xms256m -Xmx1g -XX:ActiveProcessorCount=4"
bin/camunda --server.address=127.0.0.1 --server.port=18929 \
  --management.server.address=127.0.0.1 --management.server.port=18930
```

The smoke observed the following results on standalone 8.9.29 with the
checked-in BPMN SHA-256 `3a1a5567fe81ef88ab10e7ad68564c9a6ffbd6a671eaa3006a038285c32e2443`:

| Current task decision | Synthetic readback | Recorded result |
|---|---|---|
| Approve | Resolved | `Finished`, `OBSERVED_RESOLVED` |
| Approve | Pending | `Finished`, `OBSERVED_PENDING` |
| Approve | Missing | `Finished`, `UNKNOWN` |
| Deny (including an old approval in initial variables) | Not invoked | `NotAttempted`, no result |
| No decision (including an old approval in initial variables) | Not invoked | `NotAttempted`, no result |

A positive result confirms this process's branching and output mappings. It
does not validate production access controls, observe a business state change,
or attest to a real human identity.
