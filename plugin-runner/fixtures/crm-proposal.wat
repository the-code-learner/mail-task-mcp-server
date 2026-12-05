;; Synthetic import-free implementation of postmaster:crm-proposal@0.1.0.
;; 0..4 -> (engagement + 1) % 4; 5 -> 99 (intentional invalid
;; candidate to prove Core validation rejects untrusted WASM output).
;; This is a hard-coded trusted test fixture, NOT a dynamic installer.
(component
  (core module $proposal
    (func (export "propose-priority") (param i32) (result i32)
      (if (result i32) (i32.eq (local.get 0) (i32.const 5))
        (then (i32.const 99))
        (else
          (i32.rem_u (i32.add (local.get 0) (i32.const 1)) (i32.const 4))
        )
      )
    )
  )
  (core instance $instance (instantiate $proposal))
  (func (export "propose-priority") (param "engagement-level" u32) (result u32)
    (canon lift (core func $instance "propose-priority"))
  )
)
