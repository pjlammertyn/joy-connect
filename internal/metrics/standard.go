// SPDX-License-Identifier: MPL-2.0

package metrics

// WriterMetrics groups the SQLite writer metrics required by WP0.14 and SPEC §13.
type WriterMetrics struct {
	QueueDepth  *Gauge
	UnitSeconds *HistogramVec
	GroupSize   *Histogram
}

// RegisterWriterMetrics registers the standard SQLite writer metrics on r.
func RegisterWriterMetrics(r *Registry) WriterMetrics {
	return WriterMetrics{
		QueueDepth: r.Gauge(
			"joyconnect_writer_queue_depth",
			"Number of pending units waiting in the SQLite writer queue.",
		),
		UnitSeconds: r.HistogramVec(
			"joyconnect_writer_unit_seconds",
			"Execution duration of SQLite writer units in seconds.",
			DefaultBuckets,
			"flow", "prio",
		),
		GroupSize: r.Histogram(
			"joyconnect_writer_group_size",
			"Number of units committed together per SQLite writer group-commit batch.",
			[]float64{1, 2, 4, 8, 16, 32, 64, 128, 256},
		),
	}
}
