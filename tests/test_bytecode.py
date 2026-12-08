from pathlib import Path

from pqinv.detect.bytecode import analyse, blocks, disassemble

FIX = Path(__file__).parent / "fixtures" / "bytecode"
VERIFIER = "0xce172ce1f20ec0b3728c9965470eaf994a03557a"
POOL = "0xa160cdab225685da1d56aa342ad8841c3b53f291"


def code(name):
    return (FIX / f"eth-{name}.hex").read_text().strip()


def test_tornado_verifier_calls_match_the_label():
    f = analyse(code(VERIFIER))
    assert [(c.pc, c.opcode, c.address) for c in f.calls] == [
        (0x08B2, "STATICCALL", 6), (0x0947, "STATICCALL", 7), (0x0C34, "STATICCALL", 8)]
    assert f.precompiles == ["bn254-add", "bn254-mul", "bn254-pairing"]


def test_tornado_pool_has_no_precompile_call():
    # The pool's PUSH20 of revert-string text must not be read as an address.
    f = analyse(code(POOL))
    assert f.calls == []
    assert f.delegatecall  # the linked Hasher library
    assert f.proxy is None


# retSize, retOffset, argsSize, argsOffset, address, gas, STATICCALL
ECRECOVER = "6020" "6000" "6080" "6000" "6001" "5a" "fa"


def test_constant_address_is_followed():
    f = analyse("0x" + ECRECOVER)
    assert [(c.address, c.precompile) for c in f.calls] == [(1, "ecrecover")]


def test_address_from_storage_is_not_a_finding():
    f = analyse("0x" + "6020" "6000" "6080" "6000" "6001" "54" "5a" "fa")
    assert f.calls == []


def test_address_moved_by_dup_and_swap():
    # PUSH1 1 early; four arguments; DUP5 brings the 1 up; GAS; STATICCALL
    f = analyse("0x" + "6001" "6020" "6000" "6080" "6000" "84" "5a" "fa")
    assert [c.address for c in f.calls] == [1]


def test_old_solc_masks_the_address():
    # PUSH1 1, PUSH20 0xff..ff, AND, then GAS, CALL with value 0 in between
    f = analyse("0x" + "6020" "6000" "6080" "6000" "6000" "6001" "73" + "ff" * 20 + "16" "5a" "f1")
    assert [(c.opcode, c.address) for c in f.calls] == [("CALL", 1)]


def test_constant_is_carried_across_a_fall_through():
    code = "0x" + "6020" "6000" "6080" "6000" "6001" "5b" "5a" "fa"
    assert analyse(code, budget=0).calls == []
    assert [c.address for c in analyse(code).calls] == [1]


def test_constant_is_carried_through_an_internal_function_return():
    # PUSH1 1; PUSH1 ret; PUSH1 func; JUMP; STOP; func: JUMPDEST JUMP; ret: JUMPDEST,
    # four arguments, DUP5 (the 1), GAS, STATICCALL
    code = "0x" + "6001" "600a" "6008" "56" "00" "5b" "56" "5b" "6020" "6000" "6080" "6000" "84" "5a" "fa"
    assert analyse(code, budget=0).calls == []
    f = analyse(code)
    assert [(c.pc, c.address) for c in f.calls] == [(21, 1)]
    assert f.explored is True


def test_a_dynamic_jump_to_an_unknown_target_stops_the_path():
    code = "0x" + "6001" "35" "56" "5b" "6020" "6000" "6080" "6000" "6001" "5a" "fa"
    assert [c.address for c in analyse(code).calls] == [1]  # still found inside its own block


def test_push_data_is_not_executed():
    # PUSH2 0x5bfa: the bytes look like JUMPDEST STATICCALL but are data.
    instrs = disassemble(bytes.fromhex("615bfa00"))
    assert [(i.pc, i.op) for i in instrs] == [(0, 0x61), (3, 0x00)]
    assert len(blocks(instrs)) == 1


def test_minimal_proxies():
    impl = "bebebebebebebebebebebebebebebebebebebebe"
    f = analyse("0x363d3d373d3d3d363d73" + impl + "5af43d82803e903d91602b57fd5bf3")
    assert (f.proxy, f.implementation) == ("eip1167", "0x" + impl)
    f = analyse("0x365f5f375f5f365f73" + impl + "5af43d5f5f3e5f3d91602a57fd5bf3")
    assert (f.proxy, f.implementation) == ("eip1167", "0x" + impl)


def test_eip1967_slot_constant():
    slot = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
    f = analyse("0x7f" + slot + "54" "f4")
    assert f.proxy == "eip1967" and f.delegatecall


def test_selector_dispatch_and_use():
    # DUP1 PUSH4 permit EQ: dispatch. PUSH4 isValidSignature alone: use.
    f = analyse("0x" + "80" "63d505accf" "14" "631626ba7e" "50")
    assert f.selectors == {0xD505ACCF: "dispatch", 0x1626BA7E: "use"}


def test_call_in_unreachable_code_is_set_apart():
    # STOP, then a block nothing jumps to that calls ecrecover: embedded code.
    f = analyse("0x00" + "5b" + ECRECOVER)
    assert f.explored is True
    assert f.calls == []
    assert [c.precompile for c in f.unreached] == ["ecrecover"]
