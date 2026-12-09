package securevault.server.seguridad;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.SQLException;
import java.sql.Connection;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import securevault.server.datos.BitacoraRepository;
import securevault.server.datos.EventoBitacora;

/** Escribe y verifica la cadena SHA-256 de la bitácora de seguridad. */
public final class ServicioBitacora {

    private static final int TAMANO_HASH = 32;
    private static final int MAX_ACCION = 80;
    private static final int MAX_RESULTADO = 20;
    private static final int MAX_DETALLE = 500;

    private static final byte[] PREFIJO_HASH =
            "SECUREVAULT-BITACORA-1"
                    .getBytes(StandardCharsets.US_ASCII);

    private final BitacoraRepository repositorio;

    public ServicioBitacora(BitacoraRepository repositorio) {
        this.repositorio = Objects.requireNonNull(repositorio);
    }

    /**
     * Agrega un evento. El detalle debe estar sanitizado: nunca debe contener
     * contraseñas, códigos MFA ni tokens.
     *
     * La sincronización serializa escrituras dentro de una única instancia
     * del servidor.
     */
    public synchronized void registrarEvento(
            Long usuarioId,
            String accion,
            String resultado,
            String detalle,
            long fechaEpochMs)
            throws SQLException, GeneralSecurityException {

        validarEvento(usuarioId, accion, resultado, detalle, fechaEpochMs);

        byte[] hashAnterior = repositorio.obtenerUltimoHashEvento();
        byte[] hashEvento = null;
        try {
            hashEvento = calcularHash(
                    hashAnterior,
                    fechaEpochMs,
                    usuarioId,
                    accion,
                    resultado,
                    detalle);

            repositorio.insertar(
                    fechaEpochMs,
                    usuarioId,
                    accion,
                    resultado,
                    detalle,
                    hashAnterior,
                    hashEvento);
        } finally {
            limpiar(hashAnterior);
            limpiar(hashEvento);
        }
    }

    public void registrarEventoEnTransaccion(Connection conexion, Long usuarioId,
            String accion, String resultado, String detalle, long fechaEpochMs)
            throws SQLException, GeneralSecurityException {
        Objects.requireNonNull(conexion, "La conexión de la transacción es obligatoria.");
        if (!Thread.holdsLock(this)) {
            throw new IllegalStateException("La bitácora debe permanecer bloqueada hasta terminar la transacción.");
        }
        if (conexion.getAutoCommit()) {
            throw new IllegalArgumentException("El evento requiere una transacción activa.");
        }
        validarEvento(usuarioId, accion, resultado, detalle, fechaEpochMs);
        byte[] hashAnterior = repositorio.obtenerUltimoHashEvento(conexion);
        byte[] hashEvento = null;
        try {
            hashEvento = calcularHash(hashAnterior, fechaEpochMs, usuarioId, accion, resultado, detalle);
            repositorio.insertar(conexion, fechaEpochMs, usuarioId, accion, resultado,
                    detalle, hashAnterior, hashEvento);
        } finally {
            limpiar(hashAnterior);
            limpiar(hashEvento);
        }
    }

    /** Devuelve un resultado de auditoría por cada fila de la bitácora. */
    public List<ResultadoAuditoriaBitacora> verificarCadena()
            throws SQLException, GeneralSecurityException {

        List<EventoBitacora> eventos = repositorio.listarEventos();
        List<ResultadoAuditoriaBitacora> resultados = new ArrayList<>();
        byte[] hashAnteriorEsperado = new byte[TAMANO_HASH];

        try {
            for (EventoBitacora evento : eventos) {
                byte[] hashAnteriorGuardado = evento.getHashAnterior();
                byte[] hashEventoGuardado = evento.getHashEvento();
                byte[] hashCalculado = null;

                try {
                    boolean enlaceCorrecto = MessageDigest.isEqual(
                            hashAnteriorEsperado,
                            hashAnteriorGuardado);

                    hashCalculado = calcularHash(
                            hashAnteriorGuardado,
                            evento.getFechaEpochMs(),
                            evento.getUsuarioId(),
                            evento.getAccion(),
                            evento.getResultado(),
                            evento.getDetalle());

                    boolean contenidoCorrecto = MessageDigest.isEqual(
                            hashCalculado,
                            hashEventoGuardado);

                    resultados.add(new ResultadoAuditoriaBitacora(
                            evento.getEventoId(),
                            evento.getFechaEpochMs(),
                            evento.getUsuarioId(),
                            evento.getAccion(),
                            enlaceCorrecto && contenidoCorrecto,
                            crearDetalleVerificacion(
                                    enlaceCorrecto,
                                    contenidoCorrecto)));

                    limpiar(hashAnteriorEsperado);
                    hashAnteriorEsperado = hashEventoGuardado.clone();
                } finally {
                    limpiar(hashAnteriorGuardado);
                    limpiar(hashEventoGuardado);
                    limpiar(hashCalculado);
                }
            }

            return Collections.unmodifiableList(resultados);
        } finally {
            limpiar(hashAnteriorEsperado);
        }
    }

    private static byte[] calcularHash(
            byte[] hashAnterior,
            long fechaEpochMs,
            Long usuarioId,
            String accion,
            String resultado,
            String detalle)
            throws GeneralSecurityException {

        if (hashAnterior == null || hashAnterior.length != TAMANO_HASH) {
            throw new IllegalArgumentException(
                    "El hash anterior debe medir 32 bytes.");
        }

        ByteArrayOutputStream acumulador = new ByteArrayOutputStream();
        try (DataOutputStream datos = new DataOutputStream(acumulador)) {
            datos.write(PREFIJO_HASH);
            datos.write(hashAnterior);
            datos.writeLong(fechaEpochMs);
            datos.writeBoolean(usuarioId != null);
            if (usuarioId != null) {
                datos.writeLong(usuarioId);
            }
            escribirTexto(datos, accion);
            escribirTexto(datos, resultado);
            escribirTexto(datos, detalle);
            datos.flush();

            byte[] contenidoCanonico = acumulador.toByteArray();
            try {
                return MessageDigest.getInstance("SHA-256")
                        .digest(contenidoCanonico);
            } finally {
                limpiar(contenidoCanonico);
            }
        } catch (IOException excepcion) {
            throw new GeneralSecurityException(
                    "No se pudo codificar el evento de bitácora.",
                    excepcion);
        }
    }

    private static void escribirTexto(
            DataOutputStream salida,
            String texto)
            throws IOException {

        byte[] bytes = texto.getBytes(StandardCharsets.UTF_8);
        try {
            salida.writeInt(bytes.length);
            salida.write(bytes);
        } finally {
            limpiar(bytes);
        }
    }

    private static void validarEvento(
            Long usuarioId,
            String accion,
            String resultado,
            String detalle,
            long fechaEpochMs) {

        if ((usuarioId != null && usuarioId <= 0)
                || !textoValido(accion, MAX_ACCION)
                || !textoValido(resultado, MAX_RESULTADO)
                || !textoValido(detalle, MAX_DETALLE)
                || fechaEpochMs < 0) {
            throw new IllegalArgumentException(
                    "Los datos del evento de bitácora no son válidos.");
        }
    }

    private static boolean textoValido(String texto, int longitudMaxima) {
        return texto != null
                && !texto.trim().isEmpty()
                && texto.length() <= longitudMaxima;
    }

    private static String crearDetalleVerificacion(
            boolean enlaceCorrecto,
            boolean contenidoCorrecto) {

        if (enlaceCorrecto && contenidoCorrecto) {
            return "Hash del evento y enlace anterior verificados.";
        }
        if (!enlaceCorrecto && !contenidoCorrecto) {
            return "El hash anterior no coincide y el hash del evento es incorrecto.";
        }
        if (!enlaceCorrecto) {
            return "El hash anterior no coincide con el evento previo.";
        }
        return "El hash del evento no coincide con su contenido.";
    }

    private static void limpiar(byte[] datos) {
        if (datos != null) {
            Arrays.fill(datos, (byte) 0);
        }
    }
}
