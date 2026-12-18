"""Reuse the build44 replay with the stricter no-unlocked-delete expectation."""
from pathlib import Path
src = Path(__file__).resolve().parents[1] / 'build44/RecoveryUT.py'
suite = src.read_text()
needle = 'fixture = (here / "RecoveryUT.swift").read_text()'
assert suite.count(needle) == 1
extra = """
assert fixture.count("Memory.removals == removed + 1") == 2
fixture = fixture.replace("Memory.removals == removed + 1", "Memory.removals == removed")
"""
exec(compile(suite.replace(needle, needle + extra), str(src), 'exec'), {'__file__': str(src)})
