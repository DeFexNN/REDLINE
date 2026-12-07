FROM adcc-center:local
USER root
ARG LAB_UID=1000
ARG LAB_GID=1000
COPY practice /lab
RUN mkdir -p /workspace && chown ${LAB_UID}:${LAB_GID} /workspace
USER ${LAB_UID}:${LAB_GID}
ENV PYTHONPATH=/lab PYTHONUNBUFFERED=1
WORKDIR /lab
HEALTHCHECK NONE
CMD ["python", "runtime.py"]
