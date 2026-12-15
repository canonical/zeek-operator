.. meta::
   :description: Reference documentation for the metrics exposed by the Zeek charm.

.. _reference_metrics:

Metrics
=======

Each Zeek process exposes its own Prometheus endpoint on localhost. The charm
publishes the endpoints over the ``cos-agent`` relation.

.. list-table::
    :header-rows: 1

    * - Process
      - Port
    * - Manager
      - ``9991``
    * - Logger
      - ``9992``
    * - Proxy
      - ``9993``
    * - Worker (first interface)
      - ``9994``
    * - Worker (each additional interface)
      - one port higher, in ``zeek.conf`` section order

Useful metric families include:

* ``zeek_net_received_packets_total`` and
  ``zeek_net_received_bytes_total`` — packets and bytes observed.
* ``zeek_net_dropped_packets_total``, ``zeek_net_link_packets_total`` and
  ``zeek_net_packet_lag_seconds`` — worker capture health.
* ``zeek_log_writer_writes_total``,
  ``zeek_log_writer_discarded_writes_total`` and
  ``zeek_log_stream_writes_total`` — log write activity.
* ``zeek_events_queued_total``, ``zeek_events_dispatched_total`` and
  ``zeek_event_queue_overflow_drains_total`` — event loop pressure.
* ``zeek_cluster_zeromq_xpub_drops_total``,
  ``zeek_cluster_zeromq_log_push_drops_total`` and
  ``zeek_cluster_onloop_queue_blocks_total`` — cluster transport health.
* ``zeek_active_sessions`` and ``zeek_total_sessions_total`` — session state.
* ``process_cpu_user_seconds_total``, ``process_cpu_system_seconds_total``,
  ``process_resident_memory_bytes`` and ``process_open_fds`` — process
  resource usage.
* ``zeek_version_info`` — the running Zeek version.

All Zeek metrics carry a ``node`` label. ``cos-agent`` adds the
``zeek_process`` and ``zeek_interface`` labels.
