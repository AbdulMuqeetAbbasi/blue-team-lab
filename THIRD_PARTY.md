# Other people's work used here

**Attack recordings.** The two APT29 recordings come from
[OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) and are used under the MIT licence below. The recordings
themselves are not copied here. This repository holds short descriptions of their events, record numbers, a few file
names and addresses, and test results.

> MIT License
>
> Copyright (c) 2021 Open Threat Research Forge
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation
> files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy,
> modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the
> Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
> WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
> COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
> OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

**The staged attacks** follow [MITRE's APT29 emulation plan](https://github.com/center-for-threat-informed-defense/adversary_emulation_library/tree/master/apt29).
Technique names and numbers are from [MITRE ATT&CK](https://attack.mitre.org), version 20.

**Splunk** is a product of [Splunk LLC](https://www.splunk.com), used here with its Free licence. No Splunk software is copied into
this repository: `splunk/app` holds only my own searches and dashboard. Splunk has not reviewed or endorsed this work.

**Wazuh** is open source software by [Wazuh, Inc.](https://wazuh.com) The tests use its official Docker image, unchanged.

**The AI model** is [Qwen3.5-4B](https://huggingface.co/Qwen/Qwen3.5-4B) (Apache 2.0), in the
[GGUF version by Unsloth](https://huggingface.co/unsloth/Qwen3.5-4B-GGUF), run with [llama.cpp](https://github.com/ggml-org/llama.cpp) (MIT).
Neither is copied here. The idea for the test comes from [Poisoning the Watchtower](https://arxiv.org/abs/2605.24421) by Rohan Pandey and
Archit Bhujang (2026).
