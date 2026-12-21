// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package metrics defines the Prometheus metrics exported on /metrics.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	PacketsReceived = promauto.NewCounter(prometheus.CounterOpts{
		Name: "netio_packets_received_total",
		Help: "Total number of UDP packets received by the collector.",
	})

	PacketsDropped = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "netio_packets_dropped_total",
		Help: "UDP packets dropped before decoding, by reason.",
	}, []string{"reason"})

	FlowsLogged = promauto.NewCounter(prometheus.CounterOpts{
		Name: "netio_flows_logged_total",
		Help: "Total number of flows written to the log.",
	})

	DecodeErrors = promauto.NewCounter(prometheus.CounterOpts{
		Name: "netio_decode_errors_total",
		Help: "Total number of NetFlow/IPFIX decoding errors.",
	})

	RecordsDropped = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "netio_records_dropped_total",
		Help: "Flow records that were decoded but not logged, by reason.",
	}, []string{"reason"})

	WriteErrors = promauto.NewCounter(prometheus.CounterOpts{
		Name: "netio_write_errors_total",
		Help: "Errors while writing hourly log files.",
	})

	Timestamps = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "netio_timestamps_total",
		Help: "Timestamp (TSA) requests for hourly files, by result.",
	}, []string{"result"})

	Archives = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "netio_archives_total",
		Help: "Hourly archive operations, by result.",
	}, []string{"result"})

	ArchivesDeleted = promauto.NewCounter(prometheus.CounterOpts{
		Name: "netio_archives_deleted_total",
		Help: "Archives deleted because they were older than the retention period.",
	})

	PendingFiles = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "netio_pending_files",
		Help: "Closed hourly files waiting to be signed and archived.",
	})
)
