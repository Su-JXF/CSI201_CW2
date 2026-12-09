# Video support deck

Animated slides used as the visual track of the ten-minute demonstration video.
They follow the team's video script: Task 1 (Haoyuan Li), Task 2 (Yueqi Zhao),
Task 3 (Jingxuan Feng), Task 4 (Yiming Li) and Task 5 (Yuheng Wang).

The deck shows concepts only. All measured values (RTT, detection time,
mitigation time, flow counts) come from our own runs and are shown in the
terminal recordings, not in these slides.

## Use

- Open `index.html` in a browser. It is a single offline file.
- Right arrow, Space or click: next step. Left arrow: previous step.
- `N`: script lines for the current step. `O`: all steps. `H`: hide controls while recording.
  `R`: replay the current step. `F`: fullscreen.

## Source

`src/` holds the editable source (`deck.js`, built on three.js). To rebuild the
single file, serve `src/` over HTTP to preview it, then bundle `deck.js` with
esbuild (`--bundle --minify --format=iife`) and inline the result in `index.html`.
