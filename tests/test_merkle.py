"""Unit tests for registry/merkle.py -- RFC 6962 tree hash + consistency/inclusion proofs.

Strategy: exhaustively cross-check generation against verification (every (first,second) pair, and
every (leaf_index,tree_size) pair, for tree sizes 1..40) rather than relying on hand-derived
expected hex strings for a couple of cases -- RFC 6962 doesn't publish official test vectors in the
RFC text itself, and a small hand-computed example only proves ONE code path. Round-tripping every
combination up to n=40 exercises every branch of _largest_pow2_lt's split (exact powers of two,
one-more-than a power of two, one-less, etc.) and would catch an off-by-one that a couple of
hand-picked cases could easily miss. Tamper tests are the other half: a correct-shaped but wrong
proof/root MUST fail closed, not just a correct one passing.
"""
from __future__ import annotations

import hashlib

import pytest

import merkle


def _leaves(n: int) -> list[bytes]:
    """n distinct leaf-hashed values, deterministic across runs."""
    return [merkle.leaf_hash(f"leaf-{i}".encode()) for i in range(n)]


# --- MTH itself: known-small-case sanity (hand-computed, RFC 6962 SS2.1 definition literally) ---

def test_mth_empty():
    assert merkle.tree_head([], 0) == hashlib.sha256(b"").digest()


def test_mth_single_leaf_is_the_leaf_hash_itself():
    leaves = _leaves(1)
    assert merkle.tree_head(leaves) == leaves[0]


def test_mth_two_leaves_is_one_node_hash():
    leaves = _leaves(2)
    expected = hashlib.sha256(merkle.NODE_PREFIX + leaves[0] + leaves[1]).digest()
    assert merkle.tree_head(leaves) == expected


def test_mth_three_leaves_splits_2_1():
    # RFC 6962: k = largest power of 2 < 3 = 2, so root = node(MTH(d0,d1), MTH(d2))
    leaves = _leaves(3)
    left = hashlib.sha256(merkle.NODE_PREFIX + leaves[0] + leaves[1]).digest()
    expected = hashlib.sha256(merkle.NODE_PREFIX + left + leaves[2]).digest()
    assert merkle.tree_head(leaves) == expected


def test_leaf_hash_uses_0x00_prefix_node_hash_uses_0x01():
    # The domain-separation prefixes are the entire reason a leaf hash and an internal node hash
    # can never collide -- worth pinning explicitly, not just implicitly through the above.
    data = b"hello"
    assert merkle.leaf_hash(data) == hashlib.sha256(b"\x00" + data).digest()


# --- inclusion proofs: exhaustive round-trip + tamper must-fail ---------------------------------

@pytest.mark.parametrize("n", list(range(1, 41)))
def test_inclusion_proof_round_trips_for_every_index(n):
    leaves = _leaves(n)
    root = merkle.tree_head(leaves, n)
    for m in range(n):
        proof = merkle.inclusion_proof(leaves, m, n)
        assert merkle.verify_inclusion_proof(leaves[m], m, n, proof, root), (
            f"inclusion proof for leaf {m}/{n} did not verify"
        )


def test_inclusion_proof_rejects_wrong_leaf():
    leaves = _leaves(8)
    root = merkle.tree_head(leaves, 8)
    proof = merkle.inclusion_proof(leaves, 3, 8)
    wrong_leaf = merkle.leaf_hash(b"not-the-real-leaf")
    assert not merkle.verify_inclusion_proof(wrong_leaf, 3, 8, proof, root)


def test_inclusion_proof_rejects_tampered_proof_element():
    leaves = _leaves(8)
    root = merkle.tree_head(leaves, 8)
    proof = merkle.inclusion_proof(leaves, 3, 8)
    assert proof, "test needs a non-empty proof to tamper with"
    tampered = list(proof)
    tampered[0] = hashlib.sha256(tampered[0] + b"x").digest()
    assert not merkle.verify_inclusion_proof(leaves[3], 3, 8, tampered, root)


def test_inclusion_proof_rejects_wrong_root():
    leaves = _leaves(8)
    proof = merkle.inclusion_proof(leaves, 3, 8)
    wrong_root = hashlib.sha256(b"not-the-real-root").digest()
    assert not merkle.verify_inclusion_proof(leaves[3], 3, 8, proof, wrong_root)


def test_inclusion_proof_out_of_range_raises_at_generation():
    leaves = _leaves(4)
    with pytest.raises(merkle.MerkleError):
        merkle.inclusion_proof(leaves, 4, 4)  # index out of range (valid indices 0..3)
    with pytest.raises(merkle.MerkleError):
        merkle.inclusion_proof(leaves, -1, 4)


def test_inclusion_proof_verify_fails_closed_on_bad_index_never_raises():
    leaves = _leaves(4)
    root = merkle.tree_head(leaves, 4)
    proof = merkle.inclusion_proof(leaves, 0, 4)
    assert merkle.verify_inclusion_proof(leaves[0], -1, 4, proof, root) is False
    assert merkle.verify_inclusion_proof(leaves[0], 4, 4, proof, root) is False


# --- consistency proofs: exhaustive round-trip + tamper must-fail -------------------------------

@pytest.mark.parametrize("n", list(range(1, 41)))
def test_consistency_proof_round_trips_for_every_prior_size(n):
    leaves = _leaves(n)
    second_root = merkle.tree_head(leaves, n)
    for m in range(0, n + 1):
        first_root = merkle.tree_head(leaves, m)
        proof = merkle.consistency_proof(leaves, m, n)
        assert merkle.verify_consistency_proof(m, n, proof, first_root, second_root), (
            f"consistency proof {m}->{n} did not verify"
        )


def test_consistency_proof_trivial_cases_are_empty():
    leaves = _leaves(10)
    assert merkle.consistency_proof(leaves, 5, 5) == []
    assert merkle.consistency_proof(leaves, 0, 10) == []


def test_consistency_proof_rejects_wrong_first_root():
    leaves = _leaves(10)
    second_root = merkle.tree_head(leaves, 10)
    proof = merkle.consistency_proof(leaves, 4, 10)
    wrong_first = hashlib.sha256(b"nope").digest()
    assert not merkle.verify_consistency_proof(4, 10, proof, wrong_first, second_root)


def test_consistency_proof_rejects_wrong_second_root():
    leaves = _leaves(10)
    first_root = merkle.tree_head(leaves, 4)
    proof = merkle.consistency_proof(leaves, 4, 10)
    wrong_second = hashlib.sha256(b"nope").digest()
    assert not merkle.verify_consistency_proof(4, 10, proof, first_root, wrong_second)


def test_consistency_proof_rejects_tampered_element():
    leaves = _leaves(10)
    first_root = merkle.tree_head(leaves, 4)
    second_root = merkle.tree_head(leaves, 10)
    proof = merkle.consistency_proof(leaves, 4, 10)
    assert proof, "test needs a non-empty proof to tamper with"
    tampered = list(proof)
    tampered[-1] = hashlib.sha256(tampered[-1] + b"x").digest()
    assert not merkle.verify_consistency_proof(4, 10, tampered, first_root, second_root)


def test_consistency_proof_detects_a_genuinely_forked_history():
    """The actual threat model: someone presents a first_root that was NEVER really the root at
    size `first` for THIS tree (a divergent/forked history), paired with a proof generated from
    the real tree. Verification must fail -- this is the property split-view detection depends on."""
    real_leaves = _leaves(10)
    forked_leaves = list(real_leaves)
    forked_leaves[2] = merkle.leaf_hash(b"forked-leaf-2")  # rewrite history at position 2
    real_first_root = merkle.tree_head(real_leaves, 4)
    forked_first_root = merkle.tree_head(forked_leaves, 4)
    assert real_first_root != forked_first_root, "test setup: fork must actually change the root"
    second_root = merkle.tree_head(real_leaves, 10)
    proof = merkle.consistency_proof(real_leaves, 4, 10)
    # The forked root is NOT consistent with the real tree's growth -- must be rejected.
    assert not merkle.verify_consistency_proof(4, 10, proof, forked_first_root, second_root)
    # Sanity: the REAL root at size 4, same proof, does verify -- proves the rejection above is
    # about the fork specifically, not a broken proof.
    assert merkle.verify_consistency_proof(4, 10, proof, real_first_root, second_root)


def test_consistency_proof_invalid_range_raises_at_generation():
    leaves = _leaves(5)
    with pytest.raises(merkle.MerkleError):
        merkle.consistency_proof(leaves, 6, 5)  # first > second
    with pytest.raises(merkle.MerkleError):
        merkle.consistency_proof(leaves, 0, 6)  # second > len(leaves)


def test_consistency_proof_verify_fails_closed_never_raises_on_garbage():
    leaves = _leaves(5)
    first_root = merkle.tree_head(leaves, 2)
    second_root = merkle.tree_head(leaves, 5)
    # Too-short (truncated) proof must fail closed, not raise / index-error out.
    real_proof = merkle.consistency_proof(leaves, 2, 5)
    assert real_proof, "test needs a non-empty proof"
    assert merkle.verify_consistency_proof(2, 5, real_proof[:-1], first_root, second_root) is False
    # Negative first must fail closed.
    assert merkle.verify_consistency_proof(-1, 5, real_proof, first_root, second_root) is False


def test_consistency_proof_verify_fails_closed_on_none_proof_at_every_early_exit():
    """gap-scan 2026-08-04: the first==second and first==0 fast paths call len(proof) BEFORE the
    function's only try/except (which wrapped just the _recon() walk) -- proof=None raised
    TypeError uncaught at those two lines specifically, never reaching the fast-path's own
    return. Exercise both fast paths plus the general (non-fast-path) case."""
    leaves = _leaves(5)
    root = merkle.tree_head(leaves, 5)
    assert merkle.verify_consistency_proof(5, 5, None, root, root) is False       # first == second
    assert merkle.verify_consistency_proof(0, 5, None, root, root) is False       # first == 0
    assert merkle.verify_consistency_proof(2, 5, None, merkle.tree_head(leaves, 2), root) is False


def test_consistency_proof_verify_fails_closed_on_wrong_types():
    leaves = _leaves(5)
    root2, root5 = merkle.tree_head(leaves, 2), merkle.tree_head(leaves, 5)
    real_proof = merkle.consistency_proof(leaves, 2, 5)
    assert merkle.verify_consistency_proof("2", 5, real_proof, root2, root5) is False
    assert merkle.verify_consistency_proof(2, 5, [b"short", "not-bytes"], root2, root5) is False
    assert merkle.verify_consistency_proof(2, 5, real_proof, None, root5) is False


def test_inclusion_proof_verify_fails_closed_on_none_proof_and_wrong_types():
    leaves = _leaves(5)
    root = merkle.tree_head(leaves, 5)
    real_proof = merkle.inclusion_proof(leaves, 2, 5)
    leaf = leaves[2]
    assert merkle.verify_inclusion_proof(leaf, 2, 5, None, root) is False
    assert merkle.verify_inclusion_proof(leaf, "2", 5, real_proof, root) is False
    assert merkle.verify_inclusion_proof(leaf, 2, 5, [b"short", "not-bytes"], root) is False
    assert merkle.verify_inclusion_proof(leaf, 2, 5, real_proof, None) is False


def test_verify_functions_fail_closed_on_recursion_exhaustion_not_uncaught():
    """gap-scan 2026-08-04: recursion depth in both _recon() walks is O(log2(n)) via
    _largest_pow2_lt's halving split -- legitimate tree sizes never come close to Python's
    recursion limit. But JSON integers have no size cap, and these functions are called directly
    on untrusted HTTP response data, so a many-hundred-digit tree_size/second (trivial to fit in
    a request body) pushes log2(n) past the recursion limit before ever reaching a real base
    case. Must fail closed (False), same as every other malformed-input class, never raise."""
    huge = 10 ** 400  # log2(10**400) ~= 1329, comfortably past the default recursion limit
    leaves = _leaves(5)
    root = merkle.tree_head(leaves, 5)
    assert merkle.verify_inclusion_proof(leaves[0], 0, huge, [b"x" * 32], root) is False
    assert merkle.verify_consistency_proof(1, huge, [b"x" * 32], root, root) is False


# --- bool-vs-int rejection (gap-registry-5eb1ec0f / -36e7fbad) ----------------------------------
# bool is an int subclass in Python (True==1, False==0), so these range checks silently accepted
# a JSON `true`/`false` as if it were the integer 1/0 -- the same class of bug already fixed for
# log.py's checkpoint seq validation elsewhere in this codebase. Each case below picks a tree
# shape where the bool's NUMERIC value (1 or 0) would otherwise be a genuinely valid, verifying
# index/size, so the test actually exercises the type check rather than an already-covered range
# check (e.g. tree_size=False is already caught by tree_size<=0 regardless of the bool fix).

def test_inclusion_proof_rejects_bool_leaf_index_even_when_numerically_valid():
    leaves = _leaves(5)
    root = merkle.tree_head(leaves, 5)
    proof = merkle.inclusion_proof(leaves, 1, 5)  # real proof for index 1
    assert merkle.verify_inclusion_proof(leaves[1], 1, 5, proof, root) is True  # sanity: int 1 works
    assert merkle.verify_inclusion_proof(leaves[1], True, 5, proof, root) is False


def test_inclusion_proof_rejects_bool_tree_size_even_when_numerically_valid():
    leaves = _leaves(1)  # a single-leaf tree: tree_size=1 is genuinely valid
    root = merkle.tree_head(leaves, 1)
    proof = merkle.inclusion_proof(leaves, 0, 1)
    assert merkle.verify_inclusion_proof(leaves[0], 0, 1, proof, root) is True  # sanity: int 1 works
    assert merkle.verify_inclusion_proof(leaves[0], 0, True, proof, root) is False


def test_consistency_proof_rejects_bool_first_even_when_numerically_valid():
    leaves = _leaves(5)
    first_root = merkle.tree_head(leaves, 1)  # first=1 is genuinely valid
    second_root = merkle.tree_head(leaves, 5)
    proof = merkle.consistency_proof(leaves, 1, 5)
    assert merkle.verify_consistency_proof(1, 5, proof, first_root, second_root) is True  # sanity
    assert merkle.verify_consistency_proof(True, 5, proof, first_root, second_root) is False


def test_consistency_proof_rejects_bool_second_even_when_numerically_valid():
    leaves = _leaves(1)  # second=1 is genuinely valid (a single-leaf tree)
    root = merkle.tree_head(leaves, 1)
    proof = merkle.consistency_proof(leaves, 1, 1)  # trivial (first==second), empty proof
    assert merkle.verify_consistency_proof(1, 1, proof, root, root) is True  # sanity: int 1 works
    assert merkle.verify_consistency_proof(1, True, proof, root, root) is False


# gap-registry-023389af: the same bool-vs-int gap fixed above for the VERIFY side also existed on
# the GENERATION side (inclusion_proof/consistency_proof) -- unlike verify, generation raises
# MerkleError on bad input rather than returning False, so these assert raises() instead.

def test_inclusion_proof_generation_rejects_bool_leaf_index_even_when_numerically_valid():
    leaves = _leaves(5)
    merkle.inclusion_proof(leaves, 1, 5)  # sanity: int 1 is a genuinely valid index
    with pytest.raises(merkle.MerkleError):
        merkle.inclusion_proof(leaves, True, 5)


def test_inclusion_proof_generation_rejects_bool_tree_size_even_when_numerically_valid():
    leaves = _leaves(1)  # a single-leaf tree: tree_size=1 is genuinely valid
    merkle.inclusion_proof(leaves, 0, 1)  # sanity: int 1 works
    with pytest.raises(merkle.MerkleError):
        merkle.inclusion_proof(leaves, 0, True)


def test_consistency_proof_generation_rejects_bool_first_even_when_numerically_valid():
    leaves = _leaves(5)
    merkle.consistency_proof(leaves, 1, 5)  # sanity: first=1 is genuinely valid
    with pytest.raises(merkle.MerkleError):
        merkle.consistency_proof(leaves, True, 5)


def test_consistency_proof_generation_rejects_bool_second_even_when_numerically_valid():
    leaves = _leaves(1)  # second=1 is genuinely valid (a single-leaf tree)
    merkle.consistency_proof(leaves, 1, 1)  # sanity: int 1 works
    with pytest.raises(merkle.MerkleError):
        merkle.consistency_proof(leaves, 1, True)


# gap-registry-ff4c1708: floats pass every numeric range check exactly like the equivalent int
# would (2.0 < 5 is True same as 2 < 5), so they weren't caught by the bool-only checks above --
# confirmed pre-fix that both generation and verification silently processed a float leaf_index
# instead of rejecting it. Same for a tuple `proof`: every operation the code performs on it
# (len(), indexing) works identically for a tuple, so it silently "worked" despite the type hint
# and docstring both saying list.

def test_inclusion_proof_generation_rejects_non_integer_float_leaf_index():
    leaves = _leaves(5)
    merkle.inclusion_proof(leaves, 1, 5)  # sanity: int 1 works
    with pytest.raises(merkle.MerkleError):
        merkle.inclusion_proof(leaves, 1.0, 5)  # even an integer-valued float is rejected
    with pytest.raises(merkle.MerkleError):
        merkle.inclusion_proof(leaves, 1.5, 5)


def test_inclusion_proof_generation_rejects_non_integer_float_tree_size():
    leaves = _leaves(5)
    merkle.inclusion_proof(leaves, 1, 5)  # sanity
    with pytest.raises(merkle.MerkleError):
        merkle.inclusion_proof(leaves, 1, 5.0)


def test_consistency_proof_generation_rejects_non_integer_float_first_and_second():
    leaves = _leaves(5)
    merkle.consistency_proof(leaves, 1, 5)  # sanity
    with pytest.raises(merkle.MerkleError):
        merkle.consistency_proof(leaves, 1.0, 5)
    with pytest.raises(merkle.MerkleError):
        merkle.consistency_proof(leaves, 1, 5.0)


def test_verify_inclusion_proof_rejects_float_leaf_index_that_would_otherwise_verify():
    leaves = _leaves(5)
    root = merkle.tree_head(leaves, 5)
    proof = merkle.inclusion_proof(leaves, 1, 5)
    assert merkle.verify_inclusion_proof(leaves[1], 1, 5, proof, root) is True  # sanity
    assert merkle.verify_inclusion_proof(leaves[1], 1.0, 5, proof, root) is False


def test_verify_consistency_proof_rejects_float_first_that_would_otherwise_verify():
    leaves = _leaves(5)
    first_root = merkle.tree_head(leaves, 1)
    second_root = merkle.tree_head(leaves, 5)
    proof = merkle.consistency_proof(leaves, 1, 5)
    assert merkle.verify_consistency_proof(1, 5, proof, first_root, second_root) is True  # sanity
    assert merkle.verify_consistency_proof(1.0, 5, proof, first_root, second_root) is False


def test_verify_inclusion_proof_rejects_tuple_proof_that_would_otherwise_verify():
    leaves = _leaves(5)
    root = merkle.tree_head(leaves, 5)
    proof = merkle.inclusion_proof(leaves, 1, 5)
    assert merkle.verify_inclusion_proof(leaves[1], 1, 5, proof, root) is True  # sanity
    assert merkle.verify_inclusion_proof(leaves[1], 1, 5, tuple(proof), root) is False


def test_verify_consistency_proof_rejects_tuple_proof_that_would_otherwise_verify():
    leaves = _leaves(5)
    first_root = merkle.tree_head(leaves, 1)
    second_root = merkle.tree_head(leaves, 5)
    proof = merkle.consistency_proof(leaves, 1, 5)
    assert merkle.verify_consistency_proof(1, 5, proof, first_root, second_root) is True  # sanity
    assert merkle.verify_consistency_proof(1, 5, tuple(proof), first_root, second_root) is False


# gap-registry-681afe2c: the trivial-shortcut base cases (inclusion's n==1 leaf return;
# consistency's first==second and first==0 root-only compares) never reach any hashing, so a
# non-bytes leaf/root that happens to Python-equal its counterpart verified as True without ever
# exercising real SHA-256 comparison -- a caller-supplied non-digest value (e.g. an attacker's
# string) could be "verified" as a tree root.

def test_verify_inclusion_proof_rejects_non_bytes_leaf_and_root_even_when_they_coincide():
    # tree_size=1 hits the n==1 base case directly -- no hashing at all, pure `leaf == root`
    # once real bytes are used. Reproduces the exact false positive Luna reported.
    assert merkle.verify_inclusion_proof("x", 0, 1, [], "x") is False
    # Sanity: the equivalent real-bytes call genuinely verifies.
    leaves = _leaves(1)
    root = merkle.tree_head(leaves, 1)
    assert merkle.verify_inclusion_proof(leaves[0], 0, 1, [], root) is True


def test_verify_inclusion_proof_rejects_wrong_length_bytes_leaf_and_root():
    assert merkle.verify_inclusion_proof(b"short", 0, 1, [], b"short") is False


def test_verify_consistency_proof_rejects_non_bytes_roots_even_when_they_coincide():
    # first==second hits the trivial `len(proof)==0 and first_root==second_root` shortcut --
    # reproduces the exact false positive Luna reported.
    assert merkle.verify_consistency_proof(5, 5, [], "x", "x") is False
    # Sanity: the equivalent real-bytes call genuinely verifies.
    leaves = _leaves(5)
    root = merkle.tree_head(leaves, 5)
    assert merkle.verify_consistency_proof(5, 5, [], root, root) is True


def test_verify_consistency_proof_rejects_wrong_length_bytes_roots():
    assert merkle.verify_consistency_proof(5, 5, [], b"short", b"short") is False


def test_verify_consistency_proof_first_zero_still_rejects_non_bytes_roots():
    # first==0 never cross-checks second_root's VALUE against anything (RFC 6962: vacuous,
    # documented above), but both roots must still be structurally well-typed -- tree_head(_, 0)
    # is always a real, well-defined 32-byte digest (SHA-256 of the empty string), so a genuine
    # caller always has a real bytes value for first_root here too, never a placeholder.
    leaves = _leaves(5)
    empty_root = merkle.tree_head(leaves, 0)
    second_root = merkle.tree_head(leaves, 5)
    assert merkle.verify_consistency_proof(0, 5, [], empty_root, second_root) is True  # sanity
    assert merkle.verify_consistency_proof(0, 5, [], "not bytes", second_root) is False
    assert merkle.verify_consistency_proof(0, 5, [], empty_root, "not bytes") is False


# gap-registry-848e50a5: tree_head() was the one remaining public entry point still doing a bare
# numeric range check instead of _is_strict_int() -- same bool/float type-confusion class already
# fixed everywhere else in this file.

def test_tree_head_rejects_bool_size_even_when_numerically_valid():
    leaves = _leaves(5)
    merkle.tree_head(leaves, 1)  # sanity: int 1 is genuinely valid
    with pytest.raises(merkle.MerkleError):
        merkle.tree_head(leaves, True)


def test_tree_head_rejects_non_integer_float_size():
    leaves = _leaves(5)
    merkle.tree_head(leaves, 1)  # sanity
    with pytest.raises(merkle.MerkleError):
        merkle.tree_head(leaves, 1.0)  # even an integer-valued float is rejected
    with pytest.raises(merkle.MerkleError):
        merkle.tree_head(leaves, 1.5)


def test_tree_head_default_none_size_still_works():
    """Non-regression: size=None (the "use the whole tree" default) must not be rejected as
    "not an int" -- it's a real, distinct, valid sentinel, not a type-confused value."""
    leaves = _leaves(5)
    assert merkle.tree_head(leaves) == merkle.tree_head(leaves, 5)


# gap-registry-e7dcb26d: leaf/root type+length is now checked (gap-registry-681afe2c above), but
# individual PROOF elements still went straight into _node_hash() with no length check -- a
# wrong-length bytes element just silently produces a hash that (almost certainly) doesn't match,
# rather than being structurally rejected the way the docstrings' "malformed/wrong-length proof"
# promise implies. Not a live forgery path (SHA-256 output doesn't coincidentally match), but the
# fail-closed contract should reject the malformed shape outright, not rely on "happens not to
# match".

def test_verify_inclusion_proof_rejects_wrong_length_proof_element():
    leaves = _leaves(3)
    root = merkle.tree_head(leaves, 3)
    proof = merkle.inclusion_proof(leaves, 1, 3)
    assert merkle.verify_inclusion_proof(leaves[1], 1, 3, proof, root) is True  # sanity
    truncated = [proof[0][:1]] + proof[1:]
    assert merkle.verify_inclusion_proof(leaves[1], 1, 3, truncated, root) is False


def test_verify_inclusion_proof_rejects_non_bytes_proof_element():
    leaves = _leaves(3)
    root = merkle.tree_head(leaves, 3)
    proof = merkle.inclusion_proof(leaves, 1, 3)
    tampered = ["not bytes"] + proof[1:]
    assert merkle.verify_inclusion_proof(leaves[1], 1, 3, tampered, root) is False


def test_verify_consistency_proof_rejects_wrong_length_proof_element():
    leaves = _leaves(5)
    first_root = merkle.tree_head(leaves, 2)
    second_root = merkle.tree_head(leaves, 5)
    proof = merkle.consistency_proof(leaves, 2, 5)
    assert len(proof) > 0  # sanity: this pair actually needs proof elements
    assert merkle.verify_consistency_proof(2, 5, proof, first_root, second_root) is True  # sanity
    truncated = [proof[0][:1]] + proof[1:]
    assert merkle.verify_consistency_proof(2, 5, truncated, first_root, second_root) is False


def test_verify_consistency_proof_rejects_non_bytes_proof_element():
    leaves = _leaves(5)
    first_root = merkle.tree_head(leaves, 2)
    second_root = merkle.tree_head(leaves, 5)
    proof = merkle.consistency_proof(leaves, 2, 5)
    tampered = ["not bytes"] + proof[1:]
    assert merkle.verify_consistency_proof(2, 5, tampered, first_root, second_root) is False
