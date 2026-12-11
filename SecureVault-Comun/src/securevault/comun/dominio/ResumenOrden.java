package securevault.comun.dominio;

import java.util.Objects;

/**
 *
 * @author adair
 */
public final class ResumenOrden {

    private final Folio folio;
    private final UsuarioId solicitanteId;
    private final String nombreSolicitante;
    private final Monto monto;
    private final Beneficiario beneficiario;
    private final Descripcion descripcion;
    private final EstadoOrden estado;
    private final long fechaCreacionEpochMs;

    public ResumenOrden(
            Folio folio,
            UsuarioId solicitanteId,
            String nombreSolicitante,
            Monto monto,
            Beneficiario beneficiario,
            Descripcion descripcion,
            EstadoOrden estado,
            long fechaCreacionEpochMs) {

        this.folio = Objects.requireNonNull(folio, "El folio es obligatorio.");
        this.solicitanteId = Objects.requireNonNull(
                solicitanteId, "El solicitante es obligatorio.");
        Objects.requireNonNull(nombreSolicitante, "El nombre del solicitante es obligatorio.");
        boolean nombreVacio = nombreSolicitante.trim().isEmpty();
        if (nombreVacio) {
            throw new IllegalArgumentException("El nombre del solicitante no puede estar vacío.");
        }
        this.nombreSolicitante = nombreSolicitante;
        this.monto = Objects.requireNonNull(monto, "El monto es obligatorio.");
        this.beneficiario = Objects.requireNonNull(
                beneficiario, "El beneficiario es obligatorio.");
        this.descripcion = Objects.requireNonNull(
                descripcion, "La descripción es obligatoria.");
        this.estado = Objects.requireNonNull(estado, "El estado es obligatorio.");

        if (fechaCreacionEpochMs < 0) {
            throw new IllegalArgumentException(
                    "La fecha de creación no puede ser negativa.");
        }
        this.fechaCreacionEpochMs = fechaCreacionEpochMs;
    }

    public Folio getFolio() {
        return folio;
    }

    public UsuarioId getSolicitanteId() {
        return solicitanteId;
    }

    public String getNombreSolicitante() {
        return nombreSolicitante;
    }

    public Monto getMonto() {
        return monto;
    }

    public Beneficiario getBeneficiario() {
        return beneficiario;
    }

    public Descripcion getDescripcion() {
        return descripcion;
    }

    public EstadoOrden getEstado() {
        return estado;
    }

    public long getFechaCreacionEpochMs() {
        return fechaCreacionEpochMs;
    }
}
