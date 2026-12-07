package securevault.cliente.auditor;

import java.util.Objects;

/** Representa un evento consultado y su estado de integridad. */
public final class RegistroBitacora {

    private final long eventoId;
    private final String fecha;
    private final String usuario;
    private final String accion;
    private final String resultadoEvento;
    private final String detalleEvento;

    private EstadoIntegridad estado;
    private String detalleAuditoria;

    public RegistroBitacora(
            long eventoId,
            String fecha,
            String usuario,
            String accion,
            String resultadoEvento,
            String detalleEvento) {
        this.eventoId = eventoId;
        this.fecha = Objects.requireNonNull(fecha);
        this.usuario = Objects.requireNonNull(usuario);
        this.accion = Objects.requireNonNull(accion);
        this.resultadoEvento = Objects.requireNonNull(resultadoEvento);
        this.detalleEvento = Objects.requireNonNull(detalleEvento);
        this.estado = EstadoIntegridad.SIN_AUDITAR;
        this.detalleAuditoria = "";
    }

    public long getEventoId() {
        return eventoId;
    }

    public String getFecha() {
        return fecha;
    }

    public String getUsuario() {
        return usuario;
    }

    public String getAccion() {
        return accion;
    }

    public EstadoIntegridad getEstado() {
        return estado;
    }

    public String getDetalleMostrado() {
        String detalle = resultadoEvento.isEmpty()
                ? detalleEvento
                : resultadoEvento + " — " + detalleEvento;

        if (detalleAuditoria.isEmpty()) {
            return detalle;
        }
        if (detalle.isEmpty()) {
            return detalleAuditoria;
        }
        return detalle + " | Auditoría: " + detalleAuditoria;
    }

    public void aplicarResultadoAuditoria(
            EstadoIntegridad estado,
            String detalleAuditoria) {
        this.estado = Objects.requireNonNull(estado);
        this.detalleAuditoria = Objects.requireNonNull(detalleAuditoria);
    }
}
