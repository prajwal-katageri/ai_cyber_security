import { useState } from 'react';
import axios from 'axios';
import { api, errorMessage } from '../api/client';

type DatasetOption = {
  id: number;
  name: string;
  row_count: number;
  adapter: string;
};

type MethodMetrics = {
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  false_positive_rate: number;
  false_negative_rate: number;
  standard_deviation: Record<string, number>;
};

type MetricKey = Exclude<keyof MethodMetrics, 'standard_deviation'>;

type ComparisonResult = {
  dataset: { label_column: string; adapter: string };
  evaluation: {
    repeats: number;
    seeds: number[];
    test_rows: number;
    methods: Record<string, MethodMetrics>;
    runs: Array<{
      random_state: number;
      methods: Record<string, Pick<MethodMetrics, 'f1' | 'false_positive_rate'>>;
    }>;
  };
};

const methodLabels: Record<string, string> = {
  rule_only: 'Rule only',
  ml_only: 'ML only',
  hybrid: 'Hybrid',
};

const displayedMetrics: Array<[MetricKey, string]> = [
  ['accuracy', 'Accuracy'],
  ['precision', 'Precision'],
  ['recall', 'Recall'],
  ['f1', 'F1'],
  ['false_positive_rate', 'False-positive rate'],
  ['false_negative_rate', 'False-negative rate'],
];

export function DetectorComparison({
  datasets,
  role,
}: {
  datasets: DatasetOption[];
  role: string;
}) {
  const [datasetId, setDatasetId] = useState('');
  const [repeats, setRepeats] = useState('5');
  const [randomState, setRandomState] = useState('42');
  const [testSize, setTestSize] = useState('0.2');
  const [contamination, setContamination] = useState('0.05');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [result, setResult] = useState<ComparisonResult | null>(null);

  async function compare() {
    if (!datasetId) return;
    setBusy(true);
    setMessage('');
    setResult(null);
    try {
      const response = await api.post(
        '/ml/compare',
        {
          dataset_id: Number(datasetId),
          repeats: Number(repeats),
          random_state: Number(randomState),
          test_size: Number(testSize),
          contamination: Number(contamination),
        },
        { timeout: 600000 },
      );
      setResult(response.data);
    } catch (error) {
      setMessage(
        axios.isAxiosError(error) && error.code === 'ECONNABORTED'
          ? 'Comparison took longer than 10 minutes. Try a smaller dataset or fewer runs.'
          : errorMessage(error),
      );
    } finally {
      setBusy(false);
    }
  }

  function formatMetric(value: number, deviation: number | undefined) {
    return `${value.toFixed(3)} ± ${(deviation ?? 0).toFixed(3)}`;
  }

  return (
    <section className="panel detector-comparison">
      <div className="panel-head">
        <div>
          <h3>Compare detectors</h3>
          <p>Compare rule-only, ML-only and hybrid results across repeatable held-out splits. Large datasets may take several minutes.</p>
        </div>
      </div>
      <div className="form-grid">
        <label>
          Labeled dataset
          <select value={datasetId} onChange={(event) => setDatasetId(event.target.value)}>
            <option value="">Select a dataset</option>
            {datasets.map((dataset) => (
              <option key={dataset.id} value={dataset.id}>
                {dataset.name} · {dataset.row_count} rows · {dataset.adapter}
              </option>
            ))}
          </select>
        </label>
        <label>
          Repeated splits
          <select value={repeats} onChange={(event) => setRepeats(event.target.value)}>
            {[2, 3, 5, 10].map((count) => (
              <option key={count} value={count}>{count} runs</option>
            ))}
          </select>
        </label>
        <label>
          Starting random seed
          <input
            type="number"
            min="0"
            max="4294967295"
            value={randomState}
            onChange={(event) => setRandomState(event.target.value)}
          />
        </label>
        <label>
          Evaluation split
          <select value={testSize} onChange={(event) => setTestSize(event.target.value)}>
            <option value="0.2">80% train / 20% test</option>
            <option value="0.25">75% train / 25% test</option>
            <option value="0.3">70% train / 30% test</option>
          </select>
        </label>
        <label>
          Expected anomaly fraction
          <input
            type="number"
            min="0.01"
            max="0.5"
            step="0.01"
            value={contamination}
            onChange={(event) => setContamination(event.target.value)}
          />
        </label>
      </div>
      <p className="muted small-note">
        Results show the mean ± standard deviation across deterministic seeds. They depend on
        this dataset and label mapping and are not proof of real-world detection quality.
      </p>
      <button
        className="btn primary"
        disabled={!datasetId || busy || role === 'viewer'}
        onClick={compare}
      >
        {busy ? 'Comparing detectors…' : `Compare over ${repeats} runs`}
      </button>
      {message && <div className="notice-banner" role="alert">{message}</div>}
      {result && (
        <div className="comparison-results" aria-live="polite">
          <p className="muted">
            {result.evaluation.repeats} runs · {result.evaluation.test_rows} test rows per run ·
            {' '}seeds {result.evaluation.seeds.join(', ')} · {result.dataset.adapter} ·
            {' '}label: {result.dataset.label_column}
          </p>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>DETECTOR</th>
                  {displayedMetrics.map(([, label]) => <th key={label}>{label.toUpperCase()}</th>)}
                </tr>
              </thead>
              <tbody>
                {Object.entries(result.evaluation.methods).map(([method, metrics]) => (
                  <tr key={method}>
                    <td><b>{methodLabels[method] ?? method}</b></td>
                    {displayedMetrics.map(([key]) => (
                      <td key={key}>
                        {formatMetric(metrics[key], metrics.standard_deviation[key])}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <details>
            <summary>Per-seed results</summary>
            <div className="table-wrap">
              <table>
                <thead><tr><th>SEED</th><th>DETECTOR</th><th>F1</th><th>FALSE-POSITIVE RATE</th></tr></thead>
                <tbody>
                  {result.evaluation.runs.flatMap((run) =>
                    Object.entries(run.methods).map(([method, metrics]) => (
                      <tr key={`${run.random_state}-${method}`}>
                        <td>{run.random_state}</td>
                        <td>{methodLabels[method] ?? method}</td>
                        <td>{metrics.f1.toFixed(3)}</td>
                        <td>{metrics.false_positive_rate.toFixed(3)}</td>
                      </tr>
                    )),
                  )}
                </tbody>
              </table>
            </div>
          </details>
        </div>
      )}
    </section>
  );
}
