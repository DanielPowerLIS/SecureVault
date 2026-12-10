/**
 *
 * @author daniel
 */
package securevault.server.datos.repository;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import securevault.server.datos.ConexionBD;
import securevault.server.datos.modelo.EventoBitacora;


public final class BitacoraRepository {

    private static final int TAMANO_HASH = 32;

    private static final String OBTENER_ULTIMO_HASH =
            "SELECT hash_evento "
            + "FROM bitacora_seguridad "
            + "ORDER BY evento_id DESC "
            + "LIMIT 1";

    private static final String INSERTAR_EVENTO =
            "INSERT INTO bitacora_seguridad "
            + "(fecha_epoch_ms, usuario_id, accion, resultado, detalle, "
            + "hash_anterior, hash_evento) "
            + "VALUES (?, ?, ?, ?, ?, ?, ?)";

    private static final String LISTAR_EVENTOS =
            "SELECT evento_id, fecha_epoch_ms, usuario_id, accion, "
            + "resultado, detalle, hash_anterior, hash_evento "
            + "FROM bitacora_seguridad "
            + "ORDER BY evento_id ASC";

    private final ConexionBD conexionBD;

    public BitacoraRepository(ConexionBD conexionBD) {
        this.conexionBD = conexionBD;
    }




    public byte[] obtenerUltimoHashEvento() throws SQLException {
        try (Connection conexion = conexionBD.abrir()) {
            return obtenerUltimoHashEvento(conexion);
        }
    }

    public byte[] obtenerUltimoHashEvento(Connection conexion) throws SQLException {
        try (PreparedStatement consulta = conexion.prepareStatement(OBTENER_ULTIMO_HASH);
             ResultSet resultado = consulta.executeQuery()) {
            if (!resultado.next()) {
                return new byte[TAMANO_HASH];
            }
            byte[] hash = resultado.getBytes("hash_evento");
            if (hash == null || hash.length != TAMANO_HASH) {
                throw new SQLException("La bitácora contiene un hash con tamaño inválido.");
            }
            return hash;
        }
    }

    public void insertar(long fechaEpochMs, Long usuarioId, String accion, String resultado,
            String detalle, byte[] hashAnterior, byte[] hashEvento) throws SQLException {
        validarEntrada(fechaEpochMs, usuarioId, accion, resultado, detalle, hashAnterior, hashEvento);
        try (Connection conexion = conexionBD.abrir()) {
            insertar(conexion, fechaEpochMs, usuarioId, accion, resultado,
                    detalle, hashAnterior, hashEvento);
        }
    }

    public void insertar(Connection conexion, long fechaEpochMs, Long usuarioId, String accion,
            String resultado, String detalle, byte[] hashAnterior, byte[] hashEvento) throws SQLException {
        validarEntrada(fechaEpochMs, usuarioId, accion, resultado, detalle, hashAnterior, hashEvento);
        try (PreparedStatement insercion = conexion.prepareStatement(INSERTAR_EVENTO)) {
            insercion.setLong(1, fechaEpochMs);
            if (usuarioId == null) {
                insercion.setNull(2, Types.BIGINT);
            } else {
                insercion.setLong(2, usuarioId);
            }
            insercion.setString(3, accion);
            insercion.setString(4, resultado);
            insercion.setString(5, detalle);
            insercion.setBytes(6, hashAnterior);
            insercion.setBytes(7, hashEvento);
            if (insercion.executeUpdate() != 1) {
                throw new SQLException("No se pudo insertar el evento de bitácora.");
            }
        }
    }

    public List<EventoBitacora> listarEventos() throws SQLException {
        try (Connection conexion = conexionBD.abrir();
             PreparedStatement consulta = conexion.prepareStatement(LISTAR_EVENTOS)) {
            return leerEventos(consulta);
        }
    }

    public List<EventoBitacora> listarEventosPosteriores(long eventoPosterior, int limite)
            throws SQLException {
        if (eventoPosterior < 0 || limite < 1 || limite > 9) {
            throw new IllegalArgumentException("Los parámetros de la página no son válidos.");
        }
        String sql = "SELECT evento_id, fecha_epoch_ms, usuario_id, accion, "
                + "resultado, detalle, hash_anterior, hash_evento "
                + "FROM bitacora_seguridad WHERE evento_id > ? "
                + "ORDER BY evento_id ASC LIMIT ?";
        try (Connection conexion = conexionBD.abrir();
             PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setLong(1, eventoPosterior);
            consulta.setInt(2, limite);
            return leerEventos(consulta);
        }
    }

    private static List<EventoBitacora> leerEventos(PreparedStatement consulta) throws SQLException {
        List<EventoBitacora> eventos = new ArrayList<>();
        try (ResultSet resultado = consulta.executeQuery()) {
            while (resultado.next()) {
                long usuarioLeido = resultado.getLong("usuario_id");
                Long usuarioId = resultado.wasNull() ? null : usuarioLeido;
                eventos.add(new EventoBitacora(
                        resultado.getLong("evento_id"),
                        resultado.getLong("fecha_epoch_ms"),
                        usuarioId,
                        resultado.getString("accion"),
                        resultado.getString("resultado"),
                        resultado.getString("detalle"),
                        resultado.getBytes("hash_anterior"),
                        resultado.getBytes("hash_evento")));
            }
        }
        return Collections.unmodifiableList(eventos);
    }

    private static void validarEntrada(
            long fechaEpochMs,
            Long usuarioId,
            String accion,
            String resultado,
            String detalle,
            byte[] hashAnterior,
            byte[] hashEvento) {

        if (fechaEpochMs < 0
                || (usuarioId != null && usuarioId <= 0)
                || accion == null || accion.trim().isEmpty()
                || accion.length() > 80
                || resultado == null || resultado.trim().isEmpty()
                || resultado.length() > 20
                || detalle == null || detalle.trim().isEmpty()
                || detalle.length() > 500
                || hashAnterior == null
                || hashAnterior.length != TAMANO_HASH
                || hashEvento == null
                || hashEvento.length != TAMANO_HASH) {
            throw new IllegalArgumentException(
                    "Los datos del evento de bitácora no son válidos.");
        }
    }
}
