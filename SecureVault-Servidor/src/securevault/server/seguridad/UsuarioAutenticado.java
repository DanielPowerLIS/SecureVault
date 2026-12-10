/**
 *
 * @author daniel
 */
package securevault.server.seguridad;

public final class UsuarioAutenticado {

    private final long usuarioId;
    private final String nombreUsuario;
    private final String rolCodigo;

    public UsuarioAutenticado(
            long usuarioId,
            String nombreUsuario,
            String rolCodigo) {
        this.usuarioId = usuarioId;
        this.nombreUsuario = nombreUsuario;
        this.rolCodigo = rolCodigo;
    }

    public long getUsuarioId() {
        return usuarioId;
    }

    public String getNombreUsuario() {
        return nombreUsuario;
    }

    public String getRolCodigo() {
        return rolCodigo;
    }
}
