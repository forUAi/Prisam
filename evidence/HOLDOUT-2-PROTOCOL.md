# HOLDOUT-2 — independent evaluation protocol

**Status: NOT SEALED.** No currently registered corpus may support a PRISM generalization claim. Historical seal stubs are commitments for their named evaluation events; they do not make a consumed or revealed corpus blind again.

This document is intentionally a protocol rather than an evaluation result. Raw selections, checkouts, labels, findings, and runtime artifacts stay with an independent custodian and are not public repository content.

## Why independence matters

A corpus stops being a blind holdout once its results influence implementation decisions. Renaming it or promising not to look closely does not restore independence.

The relevant property is informational separation:

```text
implementation session
    must not know
selected subjects, labels, findings, or per-class outcomes
```

PRISM records corpus role and consumption explicitly in `corpora/datasets.py`. Integrity tests reject a consumed corpus that still claims the active holdout role, and scoring tools refuse an unspent holdout outside the governed path.

## The smallest action needed to establish a holdout

An independent custodian must select and seal a candidate pool without revealing its identities or results to the implementation session. The custodian may be a separate person, isolated task, or non-interactive job whose outputs are access-controlled.

The implementation session may receive only:

- the public commitment stub;
- the frozen scoring-spec digest;
- confirmation that predeclared eligibility checks passed; and
- a result commitment at a declared checkpoint.

It must not receive repository names, contents, labels, finding details, per-class summaries, or selection hints before unsealing.

## Candidate requirements

`corpora/holdout_spec.py::CANDIDATE_REQUIREMENTS` and `SELECTION_RULE` are the executable authority. At a high level, the pool must be:

- unused by PRISM development or prior validation;
- public, pinnable, and licensed for the intended evaluation use;
- backed by machine-derivable ground truth;
- large and varied enough for the declared metrics;
- diverse across the declared languages and application shapes; and
- selected by a deterministic rule that records rejections as well as survivors.

The custodian must use the checked-in selection and sealing tools rather than hand-editing a chosen manifest.

## Custodian flow

```bash
# Build and measure a candidate pool without revealing it to implementers.
python tools/holdout2_select.py --help

# Seal the selector output. The private manifest remains outside the repository.
python tools/seal_holdout2.py seal \
  --pool path/to/private-selection.json \
  --custodian "independent-custodian"

# Inspect only public seal status and scoring-spec integrity.
python tools/seal_holdout2.py status

# Run once at a declared checkpoint against custodian-controlled checkouts.
python tools/seal_holdout2.py run \
  --checkout path/to/custodian-checkouts

# Reveal only after the checkpoint is frozen.
python tools/seal_holdout2.py unseal
```

The exact command options are enforced by the tools; `--help` is authoritative if an invocation changes.

## What the seal commits

The public stub commits digests and non-sensitive counts, not subject identities. The private manifest binds:

- the complete selected and rejected pool;
- repository revisions and ground-truth derivation rules;
- the class-family map and scoring exclusions;
- deduplication and presentation accounting;
- thresholds and gates;
- the consultation budget; and
- the frozen tool/spec digest.

Any drift in these inputs voids the seal rather than silently changing the experiment.

## Lifecycle rules

1. Selection precedes inspection by the implementation session.
2. A seal is valid only while its frozen code/spec commitments match.
3. Routine tools cannot scan an active holdout.
4. The governed runner exposes commitments, not findings, before reveal.
5. A revealed or implementation-influencing holdout is consumed.
6. A consumed corpus may remain useful for regression or diagnosis but cannot support a new generalization claim.
7. A future replacement begins with a new independent selection and identity.

Until the state is sealed by this process, evaluation outputs must not be described as evidence of out-of-sample generalization.
