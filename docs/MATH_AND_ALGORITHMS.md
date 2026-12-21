# SSK Mathematical Models, Reversible Transforms & Proofs

## 1. Exact Operational Optimization Objective

For input byte sequence $x$ and lossless recipe space $\Theta$:

$$\min_{\theta \in \Theta} S_{\text{SSK}}(x, \theta)$$

subject to:
1. **Condition A (Absolute Zero Loss):** `Decode(Encode(x, theta)) == x` and `SHA256(decoded) == SHA256(x)`.
2. **Condition B (Strict Reduction):** $S_{\text{SSK}}(x, \theta) < |x|$, where $S_{\text{SSK}}$ includes all framing overhead.

## 2. Reversible Video Frame Transforms (`ssk/transforms.py`)

### 2.1 Reversible `RGB-G` over $\mathbb{Z}_{256}$
- Forward: $(G,\ (R - G) \bmod 256,\ (B - G) \bmod 256)$
- Inverse: $R = (c_1 + c_0) \bmod 256,\ B = (c_2 + c_0) \bmod 256,\ G = c_0$
- Zero bit expansion; exact bijection for all $R, G, B \in [0, 255]$.

### 2.2 Exact Lossless Malvar–Sullivan `YCoCg-R` Lifting
- Forward:
  $$Co = R - B \in [-255, 255],\quad t = B + \lfloor Co / 2 \rfloor \in [0, 255]$$
  $$Cg = G - t \in [-255, 255],\quad Y = t + \lfloor Cg / 2 \rfloor \in [0, 255]$$
- Storage: 8-bit `Y`, 8-bit low planes `Co & 0xFF`, `Cg & 0xFF`, plus tightly packed 1-bit sign planes `Co < 0` and `Cg < 0` (so `Co = co_lo - 256 * co_neg` recovers the full 9-bit signed value bit-exactly).
- Inverse: $t = Y - \lfloor Cg / 2 \rfloor,\ G = Cg + t,\ B = t - \lfloor Co / 2 \rfloor,\ R = B + Co$.

### 2.3 Adaptive Per-Row Spatial Prediction
Each row evaluates causal predictors $\{0:\text{None},\ 1:\text{Left},\ 2:\text{Up},\ 3:\text{Avg},\ 4:\text{Paeth},\ 5:\text{MED / LOCO-I}\}$ and selects the mode minimizing the signed residual $L_1$ norm $\sum |r_x|$. Stored mode byte per row ensures exact causal reconstruction.

## 3. Custom Entropy Coders (`ssk/rangecoder.py`)

All three coders use a 32-bit carry-free integer range coder (`TOP = 2^24`, `BOT = 2^16`) with zero floating-point math:
- **`ssk_rc_o0`**: Adaptive Order-0 256-symbol frequency table with periodic halving (`>= 1` invariant).
- **`ssk_rc_o1`**: Lazy per-previous-byte Order-1 Markov conditional frequency tables.
- **`ssk_cm2`**: Online integer-weighted linear mixture of Order-0 dense, Order-1 sparse, and Order-2 bigram sparse context models. Weights reward the sharpest predicting model on each observed symbol identically on encoder and decoder.

## 4. Byte-Stream Transforms
- **Delta-Stride (`delta1..4`, `delta_auto`, `delta_o2`)**: Vectorized modular subtraction mod 256; inverse uses per-lane `cumsum mod 256`.
- **ByteShuffle (`2, 3, 4`) & BitPlane (`8 planes`)**: Exact matrix transposition preserving remainder bytes.
- **BWT + MTF + RLE0**: Manber–Myers suffix-array doubling in 16 KB blocks with exact primary index + LF-mapping inverse.
