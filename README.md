# Memento Vivere

Memento Vivere helps people bring their own approved instructions and source references back into an AI assistant's working context. It's built for long-running work, where the assistant can lose track of a decision even when the original notes are still saved.

**Release status: documentation preview.** The source code and installer are not available from this repository yet.

## How it works

1. Write guidance worth revisiting and add links or paths to relevant sources.
2. Review the exact version, choose a schedule, and approve a destination.
3. Check what arrived. Delivery, an assistant's response, and evidence that it used a source are separate observations.

The local route is designed for models you run in Ollama, with no cloud account or API key required for that route. A separate ChatGPT integration is intended for explicitly configured, authorized connections. Saving guidance does not change model weights or guarantee recall or action.

## What has been tested

A private Windows preview was tested for fresh installation, launching from an installed shortcut with an isolated test configuration, and saving and reopening a synthetic draft. Separate checks exercised upgrade and uninstall with user-data retention. These are development results, not a public release or proof of reliable reminder delivery across assistants.

The first public release will be listed under [Releases](https://github.com/pdxvoiceteacher/memento-vivere-community/releases) when available. For now, [Issues](https://github.com/pdxvoiceteacher/memento-vivere-community/issues) are open for non-sensitive documentation feedback. Do not post security findings or private data in public issues; see [Security](https://github.com/pdxvoiceteacher/memento-vivere-community/security/advisories).
