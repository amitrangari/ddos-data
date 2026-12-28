# Changelog

## v1.5.0 (2026-12-28, must equal the GitHub release / Zenodo publication date)

Security hardening. New version of v1.4.0 (10.5281/zenodo.25337865). No code
path, dataset or result used by the manuscript changes; every checked-in
output is byte-identical to v1.4.0.

Changed

- `k8s-testbed/docker-compose.yaml`: host ports 8080 (payment-gateway), 9090
  (metrics-collector) and 8089 (Locust web UI) now bind to `127.0.0.1` only.
  Before, they were reachable from every network the host was on.
- `k8s-testbed/k8s/services.yaml`: the payment-gateway, metrics-collector and
  load-generator services are `ClusterIP` instead of `LoadBalancer`. Reach them
  with `kubectl -n payment-testbed port-forward svc/<name> <port>`.
- `k8s-testbed/docker/load-generator/locustfile.py`: refuses to run (and stops
  each simulated user) unless the target host is the testbed payment-gateway.
  The Locust web UI lets its user type any host.
- `k8s-testbed/docker/attack-generator/app.py`: exits at start if any `*_URL`
  setting names a host outside the testbed services.
- `baselines-cross-dataset/{bccc-tigcdo-analysis,ctu13-csda-analysis,lbmd-unsw-nb15-crossval,calibrate_from_cicdddos2019}.py`:
  dataset locations come from `TIGCDO_DATA_ROOT` (default `data/external`)
  instead of hard-coded local paths; results JSON are written next to each
  script. `cross-dataset-results.md` and `ZENODO_UPLOAD_GUIDE.md` no longer
  contain local paths.

Repository history

- The git history was rewritten on 2026-12-28 to remove two former
  co-authors' personal email addresses from `CITATION.cff` in v1.0.0 to v1.3.0
  (their `SHA256SUMS` lines were updated to match). All commit hashes and tag
  targets changed; file contents are otherwise identical. Zenodo archives of
  earlier versions are unaffected.

## v1.4.0 (2026-12-17, must equal the GitHub release / Zenodo publication date)

Accompanies the Computers & Security manuscript ("Protocol-Coherence Scoring for Payment Transaction Defense: Where It Adds Detection Against Composite and Card-Testing Attacks"). New version of
v1.3.1 (10.5281/zenodo.23904199). All v1.3.0 code, data and results are unchanged.

Added

- `baselines-cross-dataset/ulb-lbmd-evaluation.py`, `ulb-lbmd-results.json`,
  `ulb-lbmd-results.md`: logistic regression, random forest and XGBoost inline
  classifiers on the ULB/Kaggle credit-card fraud dataset (real cardholder
  transactions, 284,807 rows, 0.173% fraud; not redistributed). Manuscript
  Table S4 and Supplement S1.5. Committed after v1.3.1 (2026-11-17), first
  released here.
- `card-dataset-check/r11_electricsheep.py`, `r11_electricsheep.json`: the
  package's R-11 detector, unchanged, on the bundled synthetic card dataset with
  merchant category standing in for BIN family. 0 fires in 10,220 eligible
  category-days (largest excess 0.18 against the 0.45 threshold). Manuscript
  Limitation L6 and Supplement S1.5.

Changed (documentation only)

- `data/ng-card-auth/NOTICE.md`: the "Why this dataset is bundled" section said
  the dataset was the empirical source of the R-11 threshold (p99 0.712,
  Cohen's d 7.67). That was true of earlier manuscript versions only; it now
  says what the current manuscript uses the dataset for.
- `REPRODUCTION.md`: v1.4.0 map and clean-copy check; the
  `calibrate_fdce_from_real_data.py` row is relabelled as earlier versions only.
  The ULB script needs scikit-learn 1.8.0 to reproduce the random-forest row
  (see REPRODUCTION.md).
- `README.md`: directory map and dataset table list the two additions.
- `CITATION.cff`, `.zenodo.json`: version 1.4.0, previous-version DOI v1.3.1,
  title of the accompanying manuscript.
- `SHA256SUMS` regenerated (now covers the added files).

Clean copy

- From a fresh clone of `release/v1.4.0`, the R-11 check reproduces its JSON
  exactly (Python 3.11, pinned requirements), and the ULB check reproduces every
  detection metric with scikit-learn 1.8.0; latencies are machine dependent.

## v1.3.1 (2026-11-02, must equal the GitHub release / Zenodo publication date)

Metadata-only release. New version of v1.3.0 (10.5281/zenodo.23787877).

Changed

- Creators: Amit J. Rangari only; he carried out all of the work. The second
  creator listed in v1.2.1 and v1.3.0 is removed from `CITATION.cff` (authors
  and preferred-citation), `.zenodo.json` (creators and description), the
  `LICENSE` copyright line, the `README.md` citation, and the footer of
  `artifacts/tigcdo-simulator.html`.
- `CITATION.cff`: version 1.3.1; `date-released` set to the release date (the
  v1.3.0 file said 2026-10-23; Zenodo issued v1.3.0 on 2026-10-30);
  `identifiers` list the concept DOI and the v1.3.0 version DOI (the v1.3.0
  file still pointed at v1.2.0).
- `.zenodo.json`: version v1.3.1; `isNewVersionOf` 10.5281/zenodo.23787877.
- `SHA256SUMS` regenerated for the changed metadata files.

Unchanged

- All code, data, calibration outputs, results, figures and REPRODUCTION.md
  are byte-identical to v1.3.0, so the v1.3.0 clean-copy verification applies
  unchanged.

## v1.3.0 (2026-10, release date set by the GitHub release)

Accompanies the round-3 revision of the MDPI *Journal of Cybersecurity and
Privacy* manuscript ("... for Payment Transaction Systems"). Code changes fix
the specification gaps found in review; every reported experiment was re-run
(paper ledger runs R-0034 to R-0057, mapped in `results/v1.3.0/RUNS.md`).
Results change; see the manuscript and `results/v1.3.0/`.

Changed (code)

- `stc/stc.py`: correlated event log with explicit join keys (STAN per BIN and
  terminal, 3DS transaction id, token cryptogram); three message flows (single
  0200/0210, dual 0220 advice, clearing) with the completion window as a
  parameter; R-05 only for unseen STANs; R-06 flags the sequence; new R-13
  orphaned cryptogram; R-01 on missing response; R-02 only after approval;
  declined terminal coherent; in-flight sequences excluded; R-03 limit scales
  with the family's rate; distributional term computed inside the STC.
- `fdce/fdce.py`: R-11 one statistic (decline-share excess over the family
  baseline, code 91 excluded, > 0.45, floor 20; watched-code share kept as an
  option, > 0.40), calibrated for repeated looks; R-12 censoring-aware (lagged
  cohort and the v1.2 same-window estimator as options); reversals count as
  non-completions; blocks expire after 600 s.
- `fdce/scenario.py`: no completion look-ahead; flows; Zipf organic profile with
  shared BIN families and merchants; Poisson or regular pacing; proportional
  dilution; the spreading adversary evaluates both rules all run (R1-006).
- `pado/pado.py`: audit stamp "DORA Art. 11(2)(c)"; Phase-1/2 bundles reachable;
  bundle-id collision fixed (12 bundles had collapsed to 3); no hard-coded
  summary values.
- `psrg/psrg.py`: f_history from consecutive high-TCS days; unseen prior 0.5.
- `clcs/clcs.py`: unsupported comments removed; `fusion_score()`.
- `run_tigcdo_eval.py`: per-configuration random streams (`RUN_SEED`); computed
  values only; Phase 1 with answered probes in two layouts; Phase 3 with and
  without s4. Seed-42 values differ from v1.2.1.
- `run_followup_analyses.py`: 50-seed bands vary `RUN_SEED`.

Added

- `baselines/` (approval-rate CUSUM, Page-Hinkley), `calibrate_r11_multilook.py`,
  `experiments/` (one driver per experiment), `tests/` (30 unit tests),
  `results/v1.3.0/`.

Documentation

- The bundled card dataset is labelled synthetic everywhere; stale reports carry
  a superseded banner; `LATENCY_CALIBRATION_MANUSCRIPT_INSERTS.md` removed;
  Python 3.11 stated in `requirements.txt` and README.

## v1.2.1 (2026-10-20, must equal the GitHub release / Zenodo publication date)

Metadata-only release. New version of v1.2.0 (10.5281/zenodo.23427525).

Changed

- Creator list corrected. The third creator listed
  in v1.2.0 is removed from `CITATION.cff` (authors and preferred-citation), `.zenodo.json`
  (creators and description), the `LICENSE` copyright line, the `README.md`
  citation, and the footer of `artifacts/tigcdo-simulator.html`.
- `CITATION.cff`: version 1.2.1; `date-released` set to the release date (the
  v1.2.0 file said 2026-10-15, which did not match the Zenodo publication
  date); `identifiers` list the concept DOI and the v1.2.0 version DOI.
- `.zenodo.json`: version v1.2.1; `isNewVersionOf` 10.5281/zenodo.23427525.
- `SHA256SUMS` regenerated for the changed metadata files.

Unchanged

- All code, data, calibration outputs, results, figures and REPRODUCTION.md
  are byte-identical to v1.2.0, so the v1.2.0 clean-copy verification applies
  unchanged.

## v1.2.0 (2026-10, release date set by the GitHub release)

Accompanies the MDPI *Journal of Cybersecurity and Privacy* version of the
manuscript. Seed-42 SLA values, the FDCE results and every calibration output
are unchanged; the false-positive rates and the scenario description change.

Fixed

- `run_tigcdo_eval.py`: the false-positive rate used the denominator
  `n_processed - n_attack_total + n_legit_rejected`, which subtracts blocked
  attack transactions and counts rejected legitimate transactions twice. It is
  now `n_legit_rejected / n_legit_total`. TIG-CDO seed-42 FPR: 0.130% (old)
  to 0.057% (pooled over attack runs, exact 95% CI 0.021% to 0.123%); the
  50-seed mean is 0.078% against the configured 0.08%. (Review R1-009.)
- `run_tigcdo_eval.py`: the CSDA comparison ignored the TPS tier and the CSDA
  phase; only "attack active" and the intensity entered the computation. The
  grid is now described as what it computes: 4 distinct conditions per
  configuration run as 39 replicate runs (3 no-attack, 12 per intensity). The
  v1.1.0 run order is kept, so seed-42 SLA values are identical. The stale
  "270 scenarios" label is gone; `run_270_scenario_evaluation` remains as an
  alias of `run_csda_evaluation`. (Review R1-008.)
- `psrg/psrg.py`: the 1.2 ms P99 was described as "measured in Envoy WASM
  production"; no WASM filter was built or measured. Relabeled as a design target.
- `pado/pado.py`: the 340 ms "mean activation latency" is the configured
  sampling mean, not a measurement; docstring and self-test labels corrected.
- `generate_paper_figures.py`: Figure 2 was drawn from hard-coded values with
  two wrong C+ cells (days 8 and 10: 0.00086 and 0.00045; correct 0.00000 and
  0.00008). It now plots `BIM_PHASE2_TRACE.json`. The configuration heatmap
  (old Figure 5), which hard-coded the defective FPRs and a throughput value
  with a configured capacity bonus, is removed.
- `followup_analyses.json`: the checked-in file held an FDCE 50-seed band from
  an older FDCE model (mean 93.856); regenerated (mean 98.624, range 98.4 to
  98.8). FPR bands now use the corrected denominator.
- `requirements.txt`: `pyarrow>=14,<16`, because pyarrow 16 needs NumPy 2,
  which the NumPy pin excludes.
- `REPRODUCTION.md`: rewritten for the JCP numbering. The old entries that
  mapped "component latency measurements" (Tables VII/XIV) and a TCS threshold
  sweep (Table XV) to `run_tigcdo_eval.py` were wrong: the script prints
  neither. The latencies are design targets; the sweep is removed.

Added

- `tigcdo_eval_results.json`: machine-readable harness output (SLA, FPR over
  all runs, over attack runs, pooled with exact CI, per-condition breakdown).
- `trace_bim_phase2.py` and `BIM_PHASE2_TRACE.json`.
- `write_fdce_results.py`: writer for `FDCE_RULE_ENGINE_RESULTS.json`; it
  reproduces the v1.1.0 file byte for byte.
- `FOLLOWUP_OUT`, `TIGCDO_RESULTS_OUT`, `TRACE_OUT`, `FDCE_RESULTS_OUT`,
  `FIG_OUT` environment overrides, so a re-run can write outside the archived files.

Known open items (not fixed in v1.2.0)

- `fdce/scenario.py` `simulate_fdce_adversarial_spread` evaluates R-12 only
  until the first detection, so at most one merchant is blocked; its block
  rate is a harness artifact (review R1-006).
- `stc/stc.py` computes the structural TCS term only; the distributional term
  and the declined-terminal exemption are not implemented (review R1-003).
- `calibrate_fdce_from_real_data.py` and `data/manifests/` still describe the
  card dataset as real; its own dataset card says it is synthetic, and the R-11
  statistic should be computed as the detector does (review R1-001, R1-002).

## v1.1.0 (2026-10-10)

Card-authorization dataset moved off Git LFS into four ordinary parquet parts,
so the Zenodo archive holds the data (v1.0.0 held only an LFS pointer). Added
`k8s-testbed/`, `scenarios/`, `data/manifests/`, the remaining calibration
outputs, `.zenodo.json` and `SHA256SUMS`. Version DOI 10.5281/zenodo.23290076.

## v1.0.0 (2026-08-19)

Initial archived release (10.5281/zenodo.22005892).
