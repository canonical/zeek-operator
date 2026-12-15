.. meta::
   :description: Reference documentation for all relation endpoints supported by the Zeek charm.

.. _reference_relation_endpoints:

Relation endpoints
==================

``general-info``
----------------

* **Interface**: ``juju-info``
* **Role**: requirer
* **Scope**: container

The implicit relation to the principal application. It places the Zeek
subordinate on the same machine as the principal unit.

.. code-block:: bash

   juju integrate <principal>:juju-info zeek:general-info

``cos-agent``
-------------

* **Interface**: ``cos_agent``
* **Role**: provider
* **Limit**: 1

Exposes Zeek's Prometheus metrics endpoints to the COS agent, such as the
OpenTelemetry Collector machine charm. Grafana Agent is deprecated but remains
compatible. Each process exposes ``/metrics`` on a localhost port: manager
``9991``, logger ``9992``, proxy ``9993`` and workers from ``9994`` onwards.

.. code-block:: bash

   juju integrate zeek:cos-agent opentelemetry-collector:cos-agent
