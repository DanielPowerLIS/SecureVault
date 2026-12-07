package securevault.server.seguridad;

/** Resultado de integridad individual para un evento de bitácora. */
public final class ResultadoAuditoriaBitacora {

    private final long eventoId;
    private final long fechaEpochMs;
    private final Long usuarioId;
    private final String accion;
    private final boolean verificado;
    private final String detalle;

    public ResultadoAuditoriaBitacora(
            long eventoId,
            long fechaEpochMs,
            Long usuarioId,
            String accion,
            boolean verificado,
            String detalle) {
        this.eventoId = eventoId;
        this.fechaEpochMs = fechaEpochMs;
        this.usuarioId = usuarioId;
        this.accion = accion;
        this.verificado = verificado;
        this.detalle = detalle;
    }

    public long getEventoId() {
        return eventoId;
    }

    public long getFechaEpochMs() {
        return fechaEpochMs;
    }

    public Long getUsuarioId() {
        return usuarioId;
    }

    public String getAccion() {
        return accion;
    }

    public boolean isVerificado() {
        return verificado;
    }

    public String getDetalle() {
        return detalle;
    }
}
