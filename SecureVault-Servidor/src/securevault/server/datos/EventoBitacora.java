package securevault.server.datos;

import java.util.Objects;

/** Representa un evento de bitácora leído de la base de datos. */
public final class EventoBitacora {

    private static final int TAMANO_HASH = 32;

    private final long eventoId;
    private final long fechaEpochMs;
    private final Long usuarioId;
    private final String accion;
    private final String resultado;
    private final String detalle;
    private final byte[] hashAnterior;
    private final byte[] hashEvento;

    public EventoBitacora(
            long eventoId,
            long fechaEpochMs,
            Long usuarioId,
            String accion,
            String resultado,
            String detalle,
            byte[] hashAnterior,
            byte[] hashEvento) {

        // Los valores leídos se conservan para que el verificador pueda
        // reportar alteraciones en vez de abortar al construir el modelo.
        this.eventoId = eventoId;
        this.fechaEpochMs = fechaEpochMs;
        this.usuarioId = usuarioId;
        // Se preserva el texto leído aunque esté vacío para que la auditoría
        // pueda marcar el registro como corrompido en vez de abortar la carga.
        this.accion = Objects.requireNonNull(accion, "La acción es obligatoria.");
        this.resultado = Objects.requireNonNull(
                resultado, "El resultado es obligatorio.");
        this.detalle = Objects.requireNonNull(detalle, "El detalle es obligatorio.");
        this.hashAnterior = validarHash(hashAnterior);
        this.hashEvento = validarHash(hashEvento);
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

    public String getResultado() {
        return resultado;
    }

    public String getDetalle() {
        return detalle;
    }

    public byte[] getHashAnterior() {
        return hashAnterior.clone();
    }

    public byte[] getHashEvento() {
        return hashEvento.clone();
    }

    private static byte[] validarHash(byte[] hash) {
        Objects.requireNonNull(hash, "El hash es obligatorio.");
        if (hash.length != TAMANO_HASH) {
            throw new IllegalArgumentException(
                    "Cada hash debe medir 32 bytes.");
        }
        return hash.clone();
    }
}
