.. meta::
   :description: How to integrate the Zeek charm with the Canonical Observability Stack (COS).

.. _how_to_integrate_with_cos:

How to integrate with COS
=========================

Zeek exposes one Prometheus endpoint per process. The charm publishes them
through the ``cos-agent`` relation to the COS agent, such as the
OpenTelemetry Collector machine charm. Grafana Agent is deprecated but remains
compatible.

Integrate the metrics path
--------------------------

Deploy the OpenTelemetry Collector subordinate alongside the same principal
and relate it to both the principal and Zeek:

.. code-block:: bash

   juju deploy opentelemetry-collector
   juju integrate <principal>:juju-info opentelemetry-collector:juju-info
   juju integrate zeek:cos-agent opentelemetry-collector:cos-agent

The collector scrapes the manager, logger, proxy and worker endpoints on
localhost ports 9991 onwards. The legacy ``grafana-agent`` charm uses the same
``cos-agent`` interface.

Collect logs
------------

Zeek writes its live logs to ``/var/log/zeek``. The COS agent's default
``/var/log/**/*log`` file scraper collects them when the agent is related to
the principal application over ``juju-info``. The agent forwards them to Loki
or to the configured remote writer.

Verify the relation data
------------------------

.. code-block:: bash

   juju show-unit zeek/0 --format=json | jq '."zeek/0"."relation-info"'

The ``cos-agent`` relation data includes a ``metrics_scrape_jobs`` entry with
one job per Zeek process.
