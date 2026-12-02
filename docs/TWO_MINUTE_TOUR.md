# A two-minute tour: save an AI handoff without sending it

A volunteer coordinator shouldn't have to re-explain the handoff rules in every new chat. Memento Vivere lets you keep those rules and their source references in your own workspace and decide separately whether, when, and where to send them.

**Look through the screenshots below, or reproduce the tour from a [fresh source workspace](../README.md#run-from-source).** The illustrated tour takes about two minutes. Installing dependencies for the hands-on version takes additional time; no model, provider account, or Windows installer is needed for that version.

## 1. Save a fictional volunteer handoff

In **Write a note**, choose **Use my own instructions — clear starting text** and enter:

> For the next volunteer handoff, list the open jobs and flag any job without a named owner. Don't guess who owns it.

For this supplied example, open **Who prepared this text?** and choose **Model prepared or rephrased text**. Choose **User supplied text** when using wording you wrote yourself. The origin label records how the text was prepared; selecting it does not run a model.

Under **Reference sources**, choose **+ Add source**. Set the label to `Volunteer checklist (example)` and the reference to `https://example.invalid/volunteer-checklist`. This address is intentionally non-resolving: the exercise needs only a reference, not a document fetch.

Choose **Save & preview**. Compare the displayed words and reference to what you entered. Leave approval unchecked and leave timing and delivery off.

![The Memento preview shows the exact volunteer instruction and labels its checklist URL as a reference only.](images/volunteer-handoff-preview.png)

*What to look for: the preview preserves your words and the reference separately. Saving the reference does not open the document or establish that anyone read it.*

## 2. Reopen the same trial workspace

Stop the source editor with Ctrl+C, run the same launch command with the same trial state directory, and reopen the local editor. The draft and checklist reference should still be there. The status should read **Needs approval** and **Delivery off**.

![The reopened Memento editor shows a saved draft, needs approval, needs timing, and delivery off.](images/volunteer-handoff-reopened.png)

*What to look for: the reopened note is available for review, but saving it did not approve or schedule it.*

## 3. Try your own example

Replace the example with one nonsensitive rule from a project you help run. Before approving anything, ask: **Is it clear what Memento would retain and what it would send?** If a step is confusing, [tell us where you got stuck](https://github.com/pdxvoiceteacher/memento-vivere-community/issues/new). Use fictional data in public feedback. Never attach private guidance, source files, or credentials.

### What this tour verifies

Reproduced from a clean public checkout at [`1725c4d4`](https://github.com/pdxvoiceteacher/memento-vivere-community/tree/1725c4d46256ce8f1ad1a64e0a55a73e118faace), on Linux x64 with Python 3.12 and Chromium. The original instruction and reference were read back through the real editor in a new browser context after stopping and starting the app. No source reading, approval, model connection, or delivery was enabled. This is a source-running walkthrough with fictional data, not Windows installer qualification or a claim about a model's recall, responses, or unattended delivery.

- [Download the Windows alpha](https://github.com/pdxvoiceteacher/memento-vivere-community/releases/tag/v0.8.0a1).
- [Inspect the source matching that installer](https://github.com/pdxvoiceteacher/memento-vivere-community/releases/download/v0.8.0a1/Memento-Vivere-0.8.0a1-corresponding-source.zip).
- [See the passing offline CI run at its exact source revision](https://github.com/pdxvoiceteacher/memento-vivere-community/actions/runs/46818191802). This run did not test the installer or live model delivery.
