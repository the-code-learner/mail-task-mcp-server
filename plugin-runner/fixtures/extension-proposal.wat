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
    ;; Real typed native event metadata. All eight words are consumed;
    ;; this checksum is only a deterministic fixture result, not a MAC.
    (func (export "evaluate-native-event-v1")
      (param i32 i64 i64 i64 i64 i64 i64 i64 i64) (result i64)
      (local $acc i64)
      (local.set $acc (i64.extend_i32_u (local.get 0)))
      (local.set $acc (i64.mul (i64.xor (local.get $acc) (local.get 1)) (i64.const 1099511628211)))
      (local.set $acc (i64.mul (i64.xor (local.get $acc) (local.get 2)) (i64.const 1099511628211)))
      (local.set $acc (i64.mul (i64.xor (local.get $acc) (local.get 3)) (i64.const 1099511628211)))
      (local.set $acc (i64.mul (i64.xor (local.get $acc) (local.get 4)) (i64.const 1099511628211)))
      (local.set $acc (i64.mul (i64.xor (local.get $acc) (local.get 5)) (i64.const 1099511628211)))
      (local.set $acc (i64.mul (i64.xor (local.get $acc) (local.get 6)) (i64.const 1099511628211)))
      (local.set $acc (i64.mul (i64.xor (local.get $acc) (local.get 7)) (i64.const 1099511628211)))
      (local.set $acc (i64.mul (i64.xor (local.get $acc) (local.get 8)) (i64.const 1099511628211)))
      (local.get $acc)
    )
  )
  (core instance $instance (instantiate $proposal))
  (func (export "evaluate-extension")
    (param "surface-kind" u32)
    (param "scalar-input" u32)
    (result u32)
    (canon lift (core func $instance "evaluate-extension"))
  )
  (func (export "evaluate-native-event-v1")
    (param "kind" u32)
    (param "event-id-high" u64) (param "event-id-low" u64)
    (param "resource-high" u64) (param "resource-low" u64)
    (param "source-sha-word-zero" u64) (param "source-sha-word-one" u64)
    (param "source-sha-word-two" u64) (param "source-sha-word-three" u64)
    (result u64)
    (canon lift (core func $instance "evaluate-native-event-v1"))
  )
)
