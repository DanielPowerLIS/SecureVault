/**
 *
 * @author daniel
 */
package securevault.server.datos.repository;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Objects;
import java.util.Optional;
import securevault.server.datos.ConexionBD;
import securevault.server.datos.modelo.UsuarioAutenticacion;





public class UsuarioRepository {

    private static final int MAXIMO_LLAVE_PUBLICA_BYTES = 1024;

    private static final String BUSCAR_POR_NOMBRE =
            "SELECT u.usuario_id, u.nombre_usuario, u.nombres, "
            + "r.codigo AS rol_codigo, "
            + "u.password_salt, u.password_hash, "
            + "u.password_iteraciones, u.activo "
            + "FROM usuarios u "
            + "JOIN roles r ON r.rol_id = u.rol_id "
            + "WHERE u.nombre_usuario = ?";

    private final ConexionBD conexionBD;

    public UsuarioRepository(ConexionBD conexionBD) {
        this.conexionBD = conexionBD;
    }

    public Optional<UsuarioAutenticacion> buscarPorNombreUsuario(
            String nombreUsuario) throws SQLException {

        try (Connection conexion = conexionBD.abrir();
             PreparedStatement consulta =
                     conexion.prepareStatement(BUSCAR_POR_NOMBRE)) {

            consulta.setString(1, nombreUsuario);

            try (ResultSet resultado = consulta.executeQuery()) {
                if (!resultado.next()) {
                    return Optional.empty();
                }

                UsuarioAutenticacion usuario =
                        new UsuarioAutenticacion(
                                resultado.getLong("usuario_id"),
                                resultado.getString("nombre_usuario"),
                                resultado.getString("nombres"),
                                resultado.getString("rol_codigo"),
                                resultado.getBytes("password_salt"),
                                resultado.getBytes("password_hash"),
                                resultado.getInt("password_iteraciones"),
                                resultado.getBoolean("activo"));

                return Optional.of(usuario);
            }
        }
    }






    public Optional<String> buscarCorreoVerificadoPorUsuarioId(
            long usuarioId) throws SQLException {

        if (usuarioId <= 0) {
            throw new IllegalArgumentException(
                    "El usuarioId debe ser positivo");
        }

        String sql = "SELECT correo_electronico FROM usuarios "
                + "WHERE usuario_id = ? AND correo_verificado_en IS NOT NULL";

        try (Connection conexion = conexionBD.abrir();
             PreparedStatement consulta = conexion.prepareStatement(sql)) {

            consulta.setLong(1, usuarioId);

            try (ResultSet resultado = consulta.executeQuery()) {
                if (!resultado.next()) {
                    return Optional.empty();
                }
                String correo = resultado.getString("correo_electronico");
                if (correo == null || correo.trim().isEmpty()) {
                    return Optional.empty();
                }
                return Optional.of(correo.trim());
            }
        }
    }


    public boolean registrarLlavePublicaSiNoExiste(
            long usuarioId, byte[] llavePublicaDer) throws SQLException {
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


    public Optional<byte[]> buscarLlavePublicaPorUsuarioId(
            long usuarioId) throws SQLException {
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
                validarLlavePublicaAlmacenada(llavePublicaDer);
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
        Objects.requireNonNull(llavePublicaDer,
                "La llave pública es obligatoria.");
        if (llavePublicaDer.length == 0
                || llavePublicaDer.length > MAXIMO_LLAVE_PUBLICA_BYTES) {
            throw new IllegalArgumentException(
                    "La llave pública debe contener entre 1 y 1024 bytes.");
        }
    }

    private static void validarLlavePublicaAlmacenada(byte[] llavePublicaDer)
            throws SQLException {
        if (llavePublicaDer.length == 0
                || llavePublicaDer.length > MAXIMO_LLAVE_PUBLICA_BYTES) {
            throw new SQLException(
                    "La llave pública almacenada tiene un tamaño inválido.");
        }
    }
}
