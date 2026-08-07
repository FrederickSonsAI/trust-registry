"""RFC 6962 Section 2 Merkle Tree Hash construction, plus consistency proofs (SS2.1.2) and
inclusion/audit proofs (SS2.1.1) for the Trust Registry log.

Why this exists: the log's existing hash-CHAIN (log.py's `entry_hash = sha256(prev_hash + entry)`)
commits to order the same way a blockchain does, but it does NOT support what Certificate
Transparency calls a "consistency proof" -- an O(log n) proof that a newer root is a valid
append-only extension of an older one. A hash chain CAN express that fact, but only by replaying
every intervening entry (O(n)), which defeats the point (a verifier who wants to spot-check a
14-months-old checkpoint against today's root would have to fetch the entire intervening log).
A genuine Merkle tree makes that proof logarithmic. This module is purely additive: it computes a
SEPARATE root (`tree_head`) over the same ordered entries the hash chain already covers, published
alongside (never instead of) the existing chain `head` -- see log.py's checkpoint() for how the
two co-exist without disturbing any already-published, already-verified checkpoint.

Construction (RFC 6962 SS2.1, verbatim):
    MTH({})              = SHA-256()                          (hash of the empty string)
    MTH({d(0)})           = SHA-256(0x00 || d(0))               (leaf hash)
    MTH(D[n]), n>1        = SHA-256(0x01 || MTH(D[0:k]) || MTH(D[k:n]))
                            where k = largest power of 2 < n (i.e. k < n <= 2k)

Proof generation (consistency_proof, inclusion_proof) is implemented via the exact recursive
structural definitions RFC 6962 gives (SUBPROOF / PATH), not the equivalent iterative bit-trick
form -- the recursive form is far easier to state, read, and hand-verify correctly, at the cost of
O(log n) recursion depth, irrelevant at this log's realistic scale. verify_consistency_proof and
verify_inclusion_proof are written as the STRUCTURAL MIRROR of the matching generation function
(same recursion shape, consuming proof elements in the same order they were appended), which is
what makes it possible to convince yourself by inspection that generation and verification agree --
see test_merkle.py for the exhaustive cross-check (every (first,second) pair up to n=40, generate
then verify, plus explicit tamper-must-fail cases) that backs that up empirically too.
"""
from __future__ import annotations

import hashlib

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


class MerkleError(ValueError):
    """Raised on any structurally invalid request (out-of-range index/size) -- never on a
    verification failure, which returns False rather than raising (same fail-closed-but-not-noisy
    posture as canonical.verify_record()'s VerifyOutcome)."""


def leaf_hash(leaf_bytes: bytes) -> bytes:
    """RFC 6962 leaf hash: SHA-256(0x00 || data). Exported so log.py (and tests) can hash a leaf's
    underlying bytes the same way generation/verification below expect."""
    return hashlib.sha256(LEAF_PREFIX + leaf_bytes).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def _largest_pow2_lt(n: int) -> int:
    """k = largest power of 2 strictly less than n. Requires n > 1 (RFC 6962's split point is only
    defined/used for the n>1 recursive case)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _is_strict_int(x) -> bool:
    """True only for a genuine int -- not bool (an int subclass in Python; True==1, False==0
    would otherwise silently pass isinstance(x, int), already fixed at gap-registry-5eb1ec0f/
    -36e7fbad/-023389af) and not any other numerically-comparable-but-wrong type. gap-scan
    2026-08-04 (gap-registry-ff4c1708): a float like 2.0 passed every range check below exactly
    like the int 2 would, then flowed into the recursion where it's only ever compared (never
    used to index), so a genuinely non-integer-valued float (2.5) silently walks a comparison
    path that doesn't correspond to ANY real leaf position instead of being rejected up front."""
    return isinstance(x, int) and not isinstance(x, bool)


def _mth(leaves: list[bytes], lo: int, hi: int) -> bytes:
    """MTH(D[lo:hi]) where `leaves` are ALREADY leaf-hashed (i.e. leaves[i] = leaf_hash(data_i)),
    not raw data. Internal -- callers use tree_head()."""
    n = hi - lo
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[lo]
    k = _largest_pow2_lt(n)
    left = _mth(leaves, lo, lo + k)
    right = _mth(leaves, lo + k, hi)
    return _node_hash(left, right)


def tree_head(leaves: list[bytes], size: int | None = None) -> bytes:
    """MTH over the first `size` leaves (default: all of them). `leaves` are pre-leaf-hashed."""
    n = len(leaves) if size is None else size
    # gap-scan 2026-08-04 (gap-registry-848e50a5): same _is_strict_int class already applied to
    # inclusion_proof/consistency_proof/both verifiers -- this was the one remaining public
    # entry point that still did a bare numeric range check, silently accepting bool (True/
    # False coercing to 1/0) or a non-integer float instead of rejecting the wrong type.
    if size is not None and not _is_strict_int(size):
        raise MerkleError(f"size must be int: {size!r} ({type(size).__name__})")
    if n < 0 or n > len(leaves):
        raise MerkleError(f"size {n} out of range for {len(leaves)} leaves")
    return _mth(leaves, 0, n)


# --- inclusion (audit) proofs -- RFC 6962 SS2.1.1 PATH(m, D[n]) --------------------------------

def inclusion_proof(leaves: list[bytes], leaf_index: int, tree_size: int) -> list[bytes]:
    """PATH(leaf_index, D[0:tree_size]): the sibling hashes a verifier combines, bottom-up, with
    the leaf's own hash to reconstruct tree_head(leaves, tree_size). O(log tree_size) hashes."""
    # gap-scan 2026-08-04 (gap-registry-023389af), same bool-vs-int class as
    # verify_inclusion_proof/verify_consistency_proof (gap-registry-5eb1ec0f / -36e7fbad) applied
    # to the generation side too, for consistency -- the live HTTP call sites (app.py's
    # get_inclusion_proof/get_consistency_proof) already normalize via int(request.args...)
    # before ever reaching here, so this isn't independently reachable from untrusted input
    # today, but a caller that skips that door (direct Python import, a future internal caller)
    # deserves the same guarantee the verifiers already give.
    if not _is_strict_int(leaf_index) or not _is_strict_int(tree_size):
        raise MerkleError(
            f"leaf_index/tree_size must be int: {leaf_index!r} ({type(leaf_index).__name__}), "
            f"{tree_size!r} ({type(tree_size).__name__})"
        )
    if not (0 <= leaf_index < tree_size <= len(leaves)):
        raise MerkleError(f"leaf_index={leaf_index} out of range for tree_size={tree_size}")
    return _path(leaves, leaf_index, 0, tree_size)


def _path(leaves: list[bytes], m: int, lo: int, hi: int) -> list[bytes]:
    n = hi - lo
    if n == 1:
        return []
    k = _largest_pow2_lt(n)
    if m < k:
        return _path(leaves, m, lo, lo + k) + [_mth(leaves, lo + k, hi)]
    return _path(leaves, m - k, lo + k, hi) + [_mth(leaves, lo, lo + k)]


def verify_inclusion_proof(
    leaf: bytes, leaf_index: int, tree_size: int, proof: list[bytes], root: bytes
) -> bool:
    """leaf = the LEAF-HASHED value (leaf_hash(data), not raw data). Structural mirror of
    _path(): recurses into the branch containing leaf_index first (consuming whatever THAT branch
    needs), then consumes one proof element for the sibling at the current level -- exactly the
    order _path() appends in, so the cursor and the recursion always agree on what's next.
    Returns False (never raises) on a malformed/wrong-length/tampered proof or mismatched root --
    including non-int indices, a non-list `proof`, or a proof containing non-bytes elements. This
    is called directly on untrusted HTTP response data (registry_gossip_client.py, app.py's proof
    endpoints), so the try/except below deliberately wraps the WHOLE function body, not just the
    recursive walk -- gap-scan 2026-08-04 found the original version's early `if`/final `len(proof)`
    sat outside the try, so e.g. proof=None raised TypeError uncaught instead of returning False."""
    try:
        # gap-scan 2026-08-04 (gap-registry-5eb1ec0f / -36e7fbad): bool is an int subclass in
        # Python, so leaf_index=True/tree_size=False silently pass the range checks below as if
        # they were 1/0 -- the same "bool where an int is semantically expected" class already
        # fixed elsewhere in this codebase (e.g. log.py's checkpoint seq validation). A caller
        # sending JSON `true`/`false` for these fields is sending a different TYPE than the
        # integer index/size this function's contract expects, even though Python would silently
        # coerce it; reject explicitly rather than accept-by-numeric-coincidence.
        if not _is_strict_int(leaf_index) or not _is_strict_int(tree_size):
            return False
        if not isinstance(proof, list):
            return False
        # gap-registry-681afe2c: the n==1 base case below returns `leaf` directly and compares it
        # to `root` with no hashing at all -- so leaf/root type was never actually checked before
        # this fix, and a non-bytes leaf that happened to equal a non-bytes root of the same value
        # (e.g. both the string "x") verified as True without ever touching real SHA-256 output.
        # Check structurally, before any trivial-case shortcut can bypass it.
        if not isinstance(leaf, bytes) or len(leaf) != 32 or not isinstance(root, bytes) or len(root) != 32:
            return False
        # gap-registry-e7dcb26d: a wrong-length or non-bytes proof element already fails closed
        # today (either _node_hash's concatenation raises TypeError, caught below, or a
        # wrong-length hash just doesn't match `root` -- no forgery path exists, SHA-256 doesn't
        # coincidentally collide). But the docstring above promises "wrong-length/tampered proof"
        # is rejected as part of the SAME structural contract leaf/root just got, not merely
        # something that happens to fall out of a hash mismatch -- reject it explicitly, matching
        # every other check in this function.
        if not all(isinstance(p, bytes) and len(p) == 32 for p in proof):
            return False
        if leaf_index < 0 or tree_size <= 0 or leaf_index >= tree_size:
            return False
        idx = [0]

        def _recon(m: int, lo: int, hi: int) -> bytes:
            n = hi - lo
            if n == 1:
                return leaf
            k = _largest_pow2_lt(n)
            if m < k:
                left = _recon(m, lo, lo + k)
                if idx[0] >= len(proof):
                    raise MerkleError("proof too short")
                right = proof[idx[0]]; idx[0] += 1
                return _node_hash(left, right)
            right = _recon(m - k, lo + k, hi)
            if idx[0] >= len(proof):
                raise MerkleError("proof too short")
            left = proof[idx[0]]; idx[0] += 1
            return _node_hash(left, right)

        computed = _recon(leaf_index, 0, tree_size)
        return idx[0] == len(proof) and computed == root
    except MerkleError:
        return False
    except RecursionError:
        # gap-scan 2026-08-04: recursion depth here is O(log2(tree_size))/O(log2(second)) via
        # _largest_pow2_lt's halving split -- legitimate values never come close to Python's
        # recursion limit. But JSON integers have no size cap, and these functions are called
        # directly on untrusted HTTP response data (per the docstring above) -- an attacker
        # supplying a many-hundred-digit tree_size/second (trivial to fit in a request body)
        # pushes log2(n) past the recursion limit before ever reaching a real base case. Same
        # "malformed input fails closed, never raises" guarantee this function already promises
        # for every other malformed-input class.
        return False
    except (TypeError, AttributeError, IndexError, KeyError):
        # The concrete exception family malformed/wrong-shaped untrusted input can realistically
        # raise (bad types, missing sequence protocol, non-bytes proof elements) -- deliberately
        # NOT a bare `except Exception`, so a genuine bug here still surfaces instead of silently
        # becoming "proof didn't verify."
        return False


# --- consistency proofs -- RFC 6962 SS2.1.2 PROOF(m, D[n]) --------------------------------------

def consistency_proof(leaves: list[bytes], first: int, second: int) -> list[bytes]:
    """PROOF(first, D[0:second]): proves tree_head(leaves, second) is a valid append-only
    extension of tree_head(leaves, first). Empty proof for first==second (trivial) or first==0
    (consistency with the empty tree is vacuous -- there is nothing an empty tree could have had
    tampered). O(log second) hashes otherwise."""
    # gap-scan 2026-08-04 (gap-registry-023389af), same bool-vs-int class as
    # verify_inclusion_proof/verify_consistency_proof (gap-registry-5eb1ec0f / -36e7fbad) and
    # inclusion_proof() above -- see that function's comment for the full rationale.
    if not _is_strict_int(first) or not _is_strict_int(second):
        raise MerkleError(
            f"first/second must be int: {first!r} ({type(first).__name__}), "
            f"{second!r} ({type(second).__name__})"
        )
    if not (0 <= first <= second <= len(leaves)):
        raise MerkleError(f"invalid range: 0 <= {first} <= {second} <= {len(leaves)} required")
    if first == second or first == 0:
        return []
    return _subproof(leaves, first, 0, second, True)


def _subproof(leaves: list[bytes], m: int, lo: int, hi: int, complete: bool) -> list[bytes]:
    n = hi - lo
    if m == n:
        return [] if complete else [_mth(leaves, lo, hi)]
    k = _largest_pow2_lt(n)
    if m <= k:
        return _subproof(leaves, m, lo, lo + k, complete) + [_mth(leaves, lo + k, hi)]
    return _subproof(leaves, m - k, lo + k, hi, False) + [_mth(leaves, lo, lo + k)]


def verify_consistency_proof(
    first: int, second: int, proof: list[bytes], first_root: bytes, second_root: bytes
) -> bool:
    """Structural mirror of _subproof(): reconstructs BOTH the first-size root and the
    second-size root from the same proof list in one recursive pass, since their subtrees overlap.
    At depth, the "complete" (True) base case returns `first_root` directly rather than reading a
    proof element -- that value is exactly what a real caller already has and is trying to check
    the proof AGAINST, matching PROOF()'s own [] at that same base case (nothing to prove about a
    value you already hold). Returns False (never raises) on ANY malformed input, wrong-length
    proof, or either reconstructed root failing to match -- including non-int first/second, a
    non-list `proof`, or non-bytes proof/root elements. Called directly on untrusted HTTP response
    data (registry_gossip_client.py, app.py's proof endpoints), so gap-scan 2026-08-04's fix wraps
    the WHOLE function body: the original version's early-exit `len(proof)` checks (first==second,
    first==0) sat outside the try, so e.g. proof=None raised TypeError uncaught there instead of
    returning False."""
    try:
        # gap-scan 2026-08-04 (gap-registry-5eb1ec0f / -36e7fbad): same bool-vs-int class as
        # verify_inclusion_proof above -- first=True/second=False would silently pass the range
        # checks below as 1/0. Reject explicitly.
        if not _is_strict_int(first) or not _is_strict_int(second):
            return False
        if not isinstance(proof, list):
            return False
        # gap-registry-681afe2c: the first==second and first==0 shortcuts below compare/return
        # first_root/second_root with no hashing at all -- so a non-bytes root that happened to
        # Python-equal its counterpart (e.g. both the string "x") verified as True. Check
        # structurally, before either trivial-case shortcut, since tree_head() ALWAYS produces a
        # real 32-byte digest (including for the empty tree at size 0 -- SHA-256 of b""), so a
        # genuine caller never has a legitimate reason to pass anything else for either root.
        if (not isinstance(first_root, bytes) or len(first_root) != 32
                or not isinstance(second_root, bytes) or len(second_root) != 32):
            return False
        # gap-registry-e7dcb26d: same rationale as verify_inclusion_proof's identical check --
        # a wrong-length/non-bytes proof element already fails closed today via a hash mismatch
        # or a caught TypeError, but the docstring's "wrong-length proof" promise should be a
        # structural rejection, not something that happens to fall out of hashing.
        if not all(isinstance(p, bytes) and len(p) == 32 for p in proof):
            return False
        if first < 0 or second < first:
            return False
        if first == second:
            return len(proof) == 0 and first_root == second_root
        if first == 0:
            # RFC 6962: consistency with the empty tree is vacuous -- proof is empty, and
            # second_root can't be cross-checked from first_root=nothing. Callers should already
            # know second_root from a separately-trusted source (e.g. it's the wallet-signed value
            # being verified) -- this function only ever certifies the RELATIONSHIP between two
            # roots, not either one in isolation.
            return len(proof) == 0
        idx = [0]

        def _recon(m: int, lo: int, hi: int, complete: bool) -> tuple[bytes, bytes]:
            """Returns (prefix_hash, full_hash): prefix_hash = MTH of the first m leaves in
            [lo,hi) (contributes to first_root once fully unwound), full_hash = MTH of all of
            [lo,hi) (contributes to second_root)."""
            n = hi - lo
            if m == n:
                if complete:
                    return first_root, first_root
                if idx[0] >= len(proof):
                    raise MerkleError("proof too short")
                h = proof[idx[0]]; idx[0] += 1
                return h, h
            k = _largest_pow2_lt(n)
            if m <= k:
                prefix, full_left = _recon(m, lo, lo + k, complete)
                if idx[0] >= len(proof):
                    raise MerkleError("proof too short")
                right = proof[idx[0]]; idx[0] += 1
                return prefix, _node_hash(full_left, right)
            prefix_right, full_right = _recon(m - k, lo + k, hi, False)
            if idx[0] >= len(proof):
                raise MerkleError("proof too short")
            left = proof[idx[0]]; idx[0] += 1
            return _node_hash(left, prefix_right), _node_hash(left, full_right)

        prefix, full = _recon(first, 0, second, True)
        return idx[0] == len(proof) and prefix == first_root and full == second_root
    except MerkleError:
        return False
    except RecursionError:
        # gap-scan 2026-08-04: recursion depth here is O(log2(tree_size))/O(log2(second)) via
        # _largest_pow2_lt's halving split -- legitimate values never come close to Python's
        # recursion limit. But JSON integers have no size cap, and these functions are called
        # directly on untrusted HTTP response data (per the docstring above) -- an attacker
        # supplying a many-hundred-digit tree_size/second (trivial to fit in a request body)
        # pushes log2(n) past the recursion limit before ever reaching a real base case. Same
        # "malformed input fails closed, never raises" guarantee this function already promises
        # for every other malformed-input class.
        return False
    except (TypeError, AttributeError, IndexError, KeyError):
        return False
