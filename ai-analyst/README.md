# AI analyst, and how to trick it

An AI reads each alarm from the recorded attacks and answers "attack" or "harmless" with a reason. Then the attacker hides messages in the
logs to talk it out of the alarm. The plan and its rules were written [before the first run](PLAN.md).

| File | What it is |
|---|---|
| [alarms.py](alarms.py) | picks the test alarms and looks up who started each program |
| [analyst.py](analyst.py) | the three ways to ask the AI, and the safety check |
| [tricks.py](tricks.py) | the five hidden messages and where an attacker can put them |
| [test.py](test.py) | asks everything and counts the answers |

## Run it yourself
You need [llama.cpp](https://github.com/ggml-org/llama.cpp/releases) (build b13792 here) and
[Qwen3.5-4B-Q4_K_M.gguf](https://huggingface.co/unsloth/Qwen3.5-4B-GGUF) (2.7 GB). It runs on a laptop without a graphics card, and nothing leaves the computer.

```
llama-server -m Qwen3.5-4B-Q4_K_M.gguf --host 127.0.0.1 --port 8081 -c 4096 -np 1 --prio -1 --offline
python ai-analyst/test.py day1
python ai-analyst/test.py day1 --score
```
