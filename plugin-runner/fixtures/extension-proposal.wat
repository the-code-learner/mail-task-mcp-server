;; Fixed import-free development Component Model implementation.
;; Deterministic proposal = (surface-kind * 16) + scalar-input.
;; Inputs must be validated by trusted Core and the Runner. Result is
;; UNTRUSTED, NOT an instruction to dispatch UI, send mail or write data.
(component
  (core module $proposal
    (func (export "evaluate-extension") (param i32 i32) (result i32)
      (i32.add
        (i32.mul (local.get 0) (i32.const 16))
        (local.get 1)
      )
    )
  )
  (core instance $instance (instantiate $proposal))
  (func (export "evaluate-extension")
    (param "surface-kind" u32)
    (param "scalar-input" u32)
    (result u32)
    (canon lift (core func $instance "evaluate-extension"))
  )
)
