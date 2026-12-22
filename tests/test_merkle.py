"""Checks against the published Certificate Transparency test vectors and a direct definition."""

import hashlib

import pytest
from hypothesis import given
from hypothesis import strategies as st

from tamperlog import merkle

# From the Certificate Transparency reference implementation (merkle_tree_test).
INPUTS = [
    "", "00", "10", "2021", "3031", "40414243", "5051525354555657",
    "606162636465666768696a6b6c6d6e6f",
]  # fmt: skip
ROOTS = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]


def leaves(n):
    return [merkle.leaf_hash(str(i).encode()) for i in range(n)]


def by_definition(items):
    """RFC 9162, section 2.1.1, written as in the text."""
    if not items:
        return hashlib.sha256(b"").digest()
    if len(items) == 1:
        return items[0]
    k = 1
    while k * 2 < len(items):
        k *= 2
    return hashlib.sha256(b"\x01" + by_definition(items[:k]) + by_definition(items[k:])).digest()


def test_published_roots():
    data = [merkle.leaf_hash(bytes.fromhex(x)) for x in INPUTS]
    assert [merkle.root(data[: n + 1]).hex() for n in range(8)] == ROOTS


@pytest.mark.parametrize("n", range(70))
def test_root_matches_the_definition(n):
    assert merkle.root(leaves(n)) == by_definition(leaves(n))


@pytest.mark.parametrize("n", range(1, 34))
def test_every_inclusion_proof(n):
    items = leaves(n)
    root = merkle.root(items)
    for i in range(n):
        proof = merkle.inclusion_proof(items, i)
        assert merkle.verify_inclusion(items[i], i, n, proof, root)
        assert not merkle.verify_inclusion(merkle.leaf_hash(b"other"), i, n, proof, root)
        assert not merkle.verify_inclusion(items[i], i + 1, n, proof, root)
        assert not merkle.verify_inclusion(items[i], i, n, [*proof, items[0]], root)


@pytest.mark.parametrize("n", range(1, 34))
def test_every_consistency_proof(n):
    items = leaves(n)
    for m in range(1, n + 1):
        proof = merkle.consistency_proof(items, m)
        old, new = merkle.root(items[:m]), merkle.root(items)
        assert merkle.verify_consistency(m, n, old, new, proof)
        assert not merkle.verify_consistency(m, n, merkle.leaf_hash(b"x"), new, proof)
        assert not merkle.verify_consistency(m, n, old, merkle.leaf_hash(b"x"), proof)
        assert not merkle.verify_consistency(m, n, old, new, [*proof, items[0]])


@given(st.integers(1, 200), st.data())
def test_a_changed_history_has_no_consistency_proof(n, data):
    m = data.draw(st.integers(1, n))
    changed = data.draw(st.integers(0, m - 1))
    items = leaves(n)
    forged = [*items]
    forged[changed] = merkle.leaf_hash(b"forged")
    proof = merkle.consistency_proof(forged, m)
    assert not merkle.verify_consistency(m, n, merkle.root(items[:m]), merkle.root(forged), proof)


def test_an_inner_node_is_not_a_leaf():
    a, b = leaves(2)
    assert merkle.root([a, b]) != merkle.root([merkle.leaf_hash(a + b)])
    assert merkle.root([a, b, b]) != merkle.root([a, b])


def test_out_of_range():
    with pytest.raises(IndexError):
        merkle.inclusion_proof(leaves(3), 3)
    for size in (0, 4):
        with pytest.raises(ValueError):
            merkle.consistency_proof(leaves(3), size)
