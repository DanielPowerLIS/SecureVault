package securevault.server.datos;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Objects;
import java.util.Optional;

/**
 *
 * @author adair
 */
public final class LlavePublicaRepository {

    private static final int MAXIMO_LLAVE_PUBLICA_BYTES = 1024;

    private final ConexionBD conexionBD;

    public LlavePublicaRepository(ConexionBD conexionBD) {
        this.conexionBD = Objects.requireNonNull(
                conexionBD, "La conexión a la base es obligatoria.");
    }

    public boolean registrarSiNoExiste(long usuarioId, byte[] llavePublicaDer)
            throws SQLException {

        validarUsuarioId(usuarioId);
        validarLlavePublica(llavePublicaDer);

        String sql = "UPDATE usuarios SET llave_publica_rsa = ? "
                + "WHERE usuario_id = ? AND activo = 1 "
                + "AND llave_publica_rsa IS NULL";

        try (Connection conexion = conexionBD.abrir();
             PreparedStatement actualizacion = conexion.prepareStatement(sql)) {

            actualizacion.setBytes(1, llavePublicaDer);
            actualizacion.setLong(2, usuarioId);

            return actualizacion.executeUpdate() == 1;
        }
    }

    public Optional<byte[]> buscarPorUsuarioId(long usuarioId)
            throws SQLException {

        validarUsuarioId(usuarioId);

        String sql = "SELECT llave_publica_rsa FROM usuarios "
                + "WHERE usuario_id = ?";

        try (Connection conexion = conexionBD.abrir();
             PreparedStatement consulta = conexion.prepareStatement(sql)) {

            consulta.setLong(1, usuarioId);

            try (ResultSet resultado = consulta.executeQuery()) {
                if (!resultado.next()) {
                    return Optional.empty();
                }

                byte[] llavePublicaDer = resultado.getBytes("llave_publica_rsa");
                if (llavePublicaDer == null) {
                    return Optional.empty();
                }

                if (llavePublicaDer.length == 0
                        || llavePublicaDer.length > MAXIMO_LLAVE_PUBLICA_BYTES) {
                    throw new SQLException(
                            "La llave pública almacenada tiene un tamaño inválido.");
                }

                return Optional.of(llavePublicaDer);
            }
        }
    }

    private static void validarUsuarioId(long usuarioId) {
        if (usuarioId <= 0) {
            throw new IllegalArgumentException(
                    "El identificador del usuario debe ser positivo.");
        }
    }

    private static void validarLlavePublica(byte[] llavePublicaDer) {
        if (llavePublicaDer == null || llavePublicaDer.length == 0
                || llavePublicaDer.length > MAXIMO_LLAVE_PUBLICA_BYTES) {
            throw new IllegalArgumentException(
                    "La llave pública debe contener entre 1 y 1024 bytes.");
        }
    }
}
