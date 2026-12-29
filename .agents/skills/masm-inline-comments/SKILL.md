---
name: masm-inline-comments
description: Enforce inline commenting and one-step-per-line conventions for Miden Assembly (.masm) files. Use when editing, reviewing, or creating .masm files.
---

# MASM Inline Commenting Conventions

## Rules

### 1. Inline comments start lowercase

Inline comments (single `#`) should begin with a lowercase letter.

```masm
# good: lowercase start
exec.native_account::remove_asset
# => [FINAL_ASSET_VALUE, note_idx, pad(11)]

# Bad: uppercase start (avoid)
# Remove the asset from the account
```

### 2. Don't over-comment obvious operations

Only add comments that provide value. Skip comments for self-explanatory operations.
Only apply this rule to new code you write. Do not remove comments that are present in the code.

**Skip comments for:**
- Simple arithmetic: `add`, `sub`, `mul`, `div`
- Basic stack ops when context is clear: `drop`, `swap`, `dup`
- Standard control flow: `if.true`, `while.true`, `end`

**Do comment:**
- Stack state after complex operations: `# => [ptr, ASSET_ID, ASSET_VALUE, end_ptr]`
- Purpose of a code block: `# compute the pointer at which we should stop iterating`
- Non-obvious logic or business rules
- TODO items and references to external specs

### 3. Blank line after `# => [...]` trackers

Insert a blank line after a `# => [...]` stack-state tracker, except when the next non-blank line is one of:

- `end` (proc / `while.true` / `if.true` / `repeat.N` closing).
- A control-flow keyword such as `else`, `else.true`, or `else.false`.
- Another `# =>` line that continues the same multi-line stack state.
- A `#` continuation comment that explains the tracker.

This pairs each stack state visually with the operation that produced it and lets the eye skim from one labeled state to the next.

**Good:**

```masm
# => [ASSET_ID, ASSET_VALUE, note_idx, pad(7)]

dupw.1 dupw.1
# => [ASSET_ID, ASSET_VALUE, ASSET_ID, ASSET_VALUE, note_idx, pad(7)]

exec.native_account::remove_asset
# => [FINAL_ASSET_VALUE, ASSET_ID, ASSET_VALUE, note_idx, pad(7)]

dropw
# => [ASSET_ID, ASSET_VALUE, note_idx, pad(7)]
```

**Also OK (no blank line before `end` or control flow):**

```masm
# => [pad(16)]
end
```

### 4. Match the doc block

An inline `# => [...]` tracker uses the same item names, capitalization, and `(N)` span notation as the `#!` doc block for the enclosing procedure (see masm-doc-comments skill):

- Single-felt names stay lowercase: `note_idx`, `final_nonce`.
- Word names stay UPPERCASE: `ASSET_ID`, `ASSET_VALUE`, `RECIPIENT`.
- `(N)` spans stay lowercase: `pad(12)`, `foreign_procedure_inputs(15)`.

Composite names like `account_id_{suffix,prefix}` are a doc-block shorthand for a group of felts. In inline trackers they decompose into their individual felts since each felt occupies one stack slot:

```masm
#! Inputs:  [account_id_{suffix,prefix}, amount]
pub proc transfer
    # => [account_id_suffix, account_id_prefix, amount]
    ...
end
```

### 5. Reuse existing terminology

Use the vocabulary already established in the surrounding code and doc comments. Do not coin new terms or colloquialisms for a concept that already has a name — a value written to a local is "stored", not "stashed". This applies to inline comments and to constant-header comments.

### 6. Comment the code, not the change or the design

Inline comments explain what the code does for a future reader, not why a particular PR made a change. Avoid PR narrative and framing such as "this is the X that prevents Y"; describe the operation and its purpose as the code stands.

An inline comment states, in one line, what the next instruction block does or which invariant it relies on. It does not:

- explain why the design is the way it is, or which alternatives were rejected
- restate reasoning from a PR review or from the procedure's `#!` doc comment
- justify the ordering of steps with rationale; that belongs in the doc comment (see masm-doc-comments skill)

**Avoid (implementation detail and rationale in an inline comment):**

```masm
# one slot beyond the approvers, for the guardian signature. It is unconditional because the
# rotation path verifies no guardian signature but scans every account procedure instead, which
# the slot also covers.
add.1

# settle the sponsorship obligation first, in pay_fee's order; the bound below guards the
# host-supplied rate, which the sponsorship amounts do not depend on
exec.fees::create_network_note_sponsorships drop
```

**Good:**

```masm
# one slot beyond the approvers, for the guardian signature
add.1

# settle the sponsorship obligation
exec.fees::create_network_note_sponsorships drop
```

### 7. Accessing a word's individual elements

When accessing individual elements of a word, show the word destructured into elements, grouped with brackets, e.g.:

```
# => [ASSET_ID, ASSET_VALUE]
# => [[asset_class_suffix, asset_class_prefix, faucet_id_suffix_and_metadata, faucet_id_prefix], ASSET_VALUE]

dup
# => [asset_class_suffix, ASSET_ID, ASSET_VALUE]
```

### 8. One logical step per line

Put one logical step on each line instead of chaining several operations. A line may hold a short idiom that forms one step, such as `padw mem_loadw_le.PTR` or `dup.1 dup.1 add`, but a load and a comparison, or an address computation and a load, go on separate lines. Follow a step that meaningfully changes the stack with a `# => [...]` tracker, so the reader sees what was loaded from where without tracing `dup.N` indices.

**Avoid:**

```masm
# => [CURRENT_ROOT, current_ptr, removed_ptr, removed_roots_end_ptr, out_ptr]
padw dup.9 mem_loadw_le dupw.1 exec.word::eq
```

**Good:**

```masm
# => [CURRENT_ROOT, current_ptr, removed_ptr, removed_roots_end_ptr, out_ptr]

# load the next removed root from removed_ptr
padw dup.9 mem_loadw_le
# => [REMOVED_ROOT, CURRENT_ROOT, current_ptr, removed_ptr, removed_roots_end_ptr, out_ptr]

dupw.1 exec.word::eq
# => [is_removed, CURRENT_ROOT, current_ptr, removed_ptr, removed_roots_end_ptr, out_ptr]
```

## Examples

**Good:**

```masm
# preserve the asset before removing it from the account
dupw.1 dupw.1
# => [ASSET_ID, ASSET_VALUE, ASSET_ID, ASSET_VALUE, note_idx, pad(7)]

exec.native_account::remove_asset
# => [FINAL_ASSET_VALUE, ASSET_ID, ASSET_VALUE, note_idx, pad(7)]

dropw
# => [ASSET_ID, ASSET_VALUE, note_idx, pad(7)]

exec.output_note::add_asset
# => [pad(16)]
```

**Avoid:**

```masm
# Swap the top two elements
swap  # swap

# Drop the word
dropw  # drops 4 elements
```
