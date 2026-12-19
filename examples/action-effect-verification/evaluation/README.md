# Synthetic refunds + Inspect AI scoring harness

Run `python refund_demo.py` from this directory. No real refunds, accounts, API or secrets. The authoritative source in this demo is an in-memory SQLite fixture. By design, six agent records claim success; exactly one refund is independently observed as complete. These counts are not estimates of real-world rates.

To run the Inspect wrapper in a disposable virtual environment:
```sh
python -m pip install -r requirements-inspect.txt
inspect eval inspect_task.py --model mockllm/model --log-dir ./logs
```
The task uses a deterministic solver and never calls the model. The replay and scoring targets exercise measurement conformance, not LLM performance. Fixture cases, independent observation and expected labels were checked locally; the Inspect wrapper compiled and scorer logic was exercised with a stand-in. A local run of Inspect AI 0.3.298 with mockllm/model scored 8/8 (accuracy 1.000). The optional control server was unavailable in the restricted environment; the evaluation still completed successfully.
