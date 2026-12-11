module
public import Aeneas
public import ShamirProofs.External.TypesExternal
public import ShamirProofs.Generated.Types
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow Error
open shamir_share

@[rust_fun "subtle::{core::convert::From<bool, subtle::Choice>}::from"]
def Bool.Insts.CoreConvertFromChoice.from (c : subtle.Choice) : Result Bool :=
  ok c

@[rust_fun "subtle::{core::ops::bit::Not<subtle::Choice, subtle::Choice>}::not"]
def subtle.Choice.Insts.CoreOpsBitNotChoice.not
    (c : subtle.Choice) : Result subtle.Choice :=
  ok (!c)

@[rust_fun "subtle::{core::convert::From<subtle::Choice, u8>}::from"]
def subtle.Choice.Insts.CoreConvertFromU8.from
    (input : Std.U8) : Result subtle.Choice :=
  if input = 0#u8 then ok false
  else if input = 1#u8 then ok true
  else fail .panic

@[rust_fun "subtle::{subtle::ConstantTimeEq<u8>}::ct_eq"]
def U8.Insts.SubtleConstantTimeEq.ct_eq
    (a b : Std.U8) : Result subtle.Choice :=
  ok (a == b)

@[rust_fun "subtle::{subtle::ConditionallySelectable<u8>}::conditional_select"]
def U8.Insts.SubtleConditionallySelectable.conditional_select
    (a b : Std.U8) (choice : subtle.Choice) : Result Std.U8 :=
  ok (if choice then b else a)

@[rust_fun "subtle::{core::convert::From<core::option::Option<@T>, subtle::CtOption<@T>>}::from"]
def core.option.Option.Insts.CoreConvertFromCtOption.from
    {T : Type _} (co : subtle.CtOption T) : Result (Option T) :=
  ok (if co.is_some then some co.value else none)

@[rust_fun "subtle::{subtle::CtOption<@T>}::new"]
def subtle.CtOption.new
    {T : Type _} (value : T) (is_some : subtle.Choice) :
    Result (subtle.CtOption T) :=
  ok { value, is_some }
