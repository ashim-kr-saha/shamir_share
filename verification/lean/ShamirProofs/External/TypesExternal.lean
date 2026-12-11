module
public import Aeneas
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow Error

@[reducible, rust_type "subtle::Choice"]
def subtle.Choice := Bool

@[rust_type "subtle::CtOption"]
structure subtle.CtOption (T : Type _) where
  value : T
  is_some : subtle.Choice
