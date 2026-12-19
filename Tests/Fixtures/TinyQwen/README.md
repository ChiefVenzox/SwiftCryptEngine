# TinyQwen test fixture

A two-layer Qwen2-style decoder trained from scratch for this repository using
Python MLX and eleven short Turkish and English sentences. The byte-level BPE
tokenizer has 340 entries. The model uses four query heads, two KV heads,
a head size of 16 and MLX affine 4-bit weights in groups of 32. The minimal
chat template returns the user text unchanged.

The prompt `Apple` should continue with ` Silicon üzerinde MLX ile token üretimi.`
and EOS. The 23 expected output IDs in the Swift tests were obtained from an
independent Python MLX decoder recomputing the complete sequence at each step.
This fixture checks offline loading, tokenization and inference. It memorizes
short examples and cannot predict the performance or quality of larger models.
