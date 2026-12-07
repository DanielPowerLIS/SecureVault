package securevault.server.datos;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Optional;

/**
 *
 * @author jdani
 */
public class UsuarioRepository {
    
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

    /**
     * Busca el correo que ya fue verificado para el usuario indicado.
     * Requiere que el esquema tenga correo_electronico y
     * correo_verificado_en.
     */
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
}
