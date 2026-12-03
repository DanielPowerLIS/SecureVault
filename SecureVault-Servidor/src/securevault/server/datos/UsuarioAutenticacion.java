package securevault.server.datos;

/**
 *
 * @author jdani
 */
public class UsuarioAutenticacion {
    private final long usuarioId;
    private final String nombreUsuario;
    private final String nombres;
    private final String rolCodigo;
    private final byte[] passwordSalt;
    private final byte[] passwordHash;
    private final int passwordIteraciones;
    private final byte[] secretoTotpCifrado;
    private final boolean activo;

    public UsuarioAutenticacion(
            long usuarioId,
            String nombreUsuario,
            String nombres,
            String rolCodigo,
            byte[] passwordSalt,
            byte[] passwordHash,
            int passwordIteraciones,
            byte[] secretoTotpCifrado,
            boolean activo) {

        this.usuarioId = usuarioId;
        this.nombreUsuario = nombreUsuario;
        this.nombres = nombres;
        this.rolCodigo = rolCodigo;
        this.passwordSalt = passwordSalt.clone();
        this.passwordHash = passwordHash.clone();
        this.passwordIteraciones = passwordIteraciones;
        this.secretoTotpCifrado = secretoTotpCifrado.clone();
        this.activo = activo;
    }

    public long getUsuarioId() {
        return usuarioId;
    }

    public String getNombreUsuario() {
        return nombreUsuario;
    }

    public String getNombres() {
        return nombres;
    }

    public String getRolCodigo() {
        return rolCodigo;
    }

    public byte[] getPasswordSalt() {
        return passwordSalt.clone();
    }

    public byte[] getPasswordHash() {
        return passwordHash.clone();
    }

    public int getPasswordIteraciones() {
        return passwordIteraciones;
    }

    public byte[] getSecretoTotpCifrado() {
        return secretoTotpCifrado.clone();
    }

    public boolean isActivo() {
        return activo;
    }
}
