import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '../api/client';
import { DetectorComparison } from './DetectorComparison';

vi.mock('../api/client', () => ({
  api: { post: vi.fn() },
  errorMessage: (error: Error) => error.message,
}));

describe('DetectorComparison', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('submits chosen repeated-split options and renders mean metrics', async () => {
    vi.mocked(api.post).mockResolvedValue({
      data: {
        dataset: { adapter: 'generic', label_column: 'label' },
        evaluation: {
          repeats: 2,
          seeds: [10, 11],
          test_rows: 8,
          methods: {
            rule_only: {
              accuracy: 0.9,
              precision: 0.8,
              recall: 0.7,
              f1: 0.75,
              false_positive_rate: 0.1,
              false_negative_rate: 0.3,
              standard_deviation: {
                accuracy: 0,
                precision: 0,
                recall: 0,
                f1: 0.02,
                false_positive_rate: 0,
                false_negative_rate: 0,
              },
            },
          },
          runs: [
            {
              random_state: 10,
              methods: { rule_only: { f1: 0.73, false_positive_rate: 0.1 } },
            },
            {
              random_state: 11,
              methods: { rule_only: { f1: 0.77, false_positive_rate: 0.1 } },
            },
          ],
        },
      },
    });

    render(
      <DetectorComparison
        role="analyst"
        datasets={[{ id: 7, name: 'Sample', row_count: 40, adapter: 'generic' }]}
      />,
    );
    fireEvent.change(screen.getByLabelText('Labeled dataset'), { target: { value: '7' } });
    fireEvent.change(screen.getByLabelText('Repeated splits'), { target: { value: '2' } });
    fireEvent.change(screen.getByLabelText('Starting random seed'), { target: { value: '10' } });
    fireEvent.click(screen.getByRole('button', { name: 'Compare over 2 runs' }));

    await waitFor(() => {
      expect(api.post).toHaveBeenCalledWith('/ml/compare', {
        dataset_id: 7,
        repeats: 2,
        random_state: 10,
        test_size: 0.2,
        contamination: 0.05,
      }, { timeout: 600000 });
    });
    expect(await screen.findByText('0.750 ± 0.020')).toBeInTheDocument();
    expect(screen.getByText('10', { selector: 'td' })).toBeInTheDocument();
  });

  it('explains how to recover when the comparison request times out', async () => {
    vi.mocked(api.post).mockRejectedValue(
      Object.assign(new Error('request timeout'), {
        isAxiosError: true,
        code: 'ECONNABORTED',
      }),
    );

    render(
      <DetectorComparison
        role="analyst"
        datasets={[{ id: 7, name: 'Sample', row_count: 40, adapter: 'generic' }]}
      />,
    );
    fireEvent.change(screen.getByLabelText('Labeled dataset'), { target: { value: '7' } });
    fireEvent.click(screen.getByRole('button', { name: 'Compare over 5 runs' }));

    expect(
      await screen.findByText(
        'Comparison took longer than 10 minutes. Try a smaller dataset or fewer runs.',
      ),
    ).toBeInTheDocument();
  });
});
