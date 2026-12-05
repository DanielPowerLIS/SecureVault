package securevault.cliente.auditor;

import java.util.Objects;

/**
 *
 * @author Gabriel Hernández Martínez
 */
public final class RegistroBitacora {

    private static final String MENSAJE_FECHA_NULA = "La fecha del registro es obligatoria";
    private static final String MENSAJE_USUARIO_NULO = "El usuario del registro es obligatorio";
    private static final String MENSAJE_ACCION_NULA = "La acción del registro es obligatoria";
    private static final String MENSAJE_ESTADO_NULO = "El estado de integridad es obligatorio";

    private final String fecha;
    private final String usuario;
    private final String accion;
    private EstadoIntegridad estado;

    /**
     * Guarda la fecha, el usuario y la acción del registro.
     */
    public RegistroBitacora(String fecha, String usuario, String accion) {
        this.fecha = Objects.requireNonNull(fecha, MENSAJE_FECHA_NULA);
        this.usuario = Objects.requireNonNull(usuario, MENSAJE_USUARIO_NULO);
        this.accion = Objects.requireNonNull(accion, MENSAJE_ACCION_NULA);
        this.estado = EstadoIntegridad.SIN_AUDITAR;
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

    public void setEstado(EstadoIntegridad estado) {
        this.estado = Objects.requireNonNull(estado, MENSAJE_ESTADO_NULO);
    }
}
