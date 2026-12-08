package securevault.cliente.seguridad;

import java.io.IOException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 *
 * @author adair
 */
public final class GeneradorCertificadoUsuario {

    private static final long VIGENCIA_CERTIFICADO_MS =
            365L * 24 * 60 * 60 * 1000;

    private static final long TOLERANCIA_RELOJ_MS = 5L * 60 * 1000;

    public X509Certificate generarCertificado(
            KeyPair llavesUsuario,
            String nombreUsuario) throws GeneralSecurityException {

        if (llavesUsuario == null
                || llavesUsuario.getPublic() == null
                || llavesUsuario.getPrivate() == null) {
            throw new IllegalArgumentException(
                    "El par de llaves del usuario es obligatorio.");
        }

        if (!"RSA".equals(llavesUsuario.getPublic().getAlgorithm())
                || !"RSA".equals(llavesUsuario.getPrivate().getAlgorithm())) {
            throw new IllegalArgumentException("Las llaves deben ser RSA.");
        }

        if (nombreUsuario == null || nombreUsuario.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "El nombre del usuario es obligatorio.");
        }

        long ahora = System.currentTimeMillis();
        Date inicioVigencia = new Date(ahora - TOLERANCIA_RELOJ_MS);
        Date finVigencia = new Date(ahora + VIGENCIA_CERTIFICADO_MS);

        BigInteger numeroSerie = new BigInteger(128, new SecureRandom())
                .add(BigInteger.ONE);

        X500Name titular = new X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.CN, nombreUsuario.trim())
                .addRDN(BCStyle.O, "SecureVault")
                .build();

        Provider proveedorCriptografico = new BouncyCastleProvider();

        JcaX509v3CertificateBuilder constructorCertificado =
                new JcaX509v3CertificateBuilder(
                        titular, numeroSerie, inicioVigencia, finVigencia,
                        titular, llavesUsuario.getPublic());

        try {
            constructorCertificado.addExtension(
                    Extension.basicConstraints, true,
                    new BasicConstraints(false));

            constructorCertificado.addExtension(
                    Extension.keyUsage, true,
                    new KeyUsage(KeyUsage.digitalSignature));

            ContentSigner firmadorCertificado =
                    new JcaContentSignerBuilder("SHA256withRSA")
                            .setProvider(proveedorCriptografico)
                            .build(llavesUsuario.getPrivate());

            X509Certificate certificado =
                    new JcaX509CertificateConverter()
                            .setProvider(proveedorCriptografico)
                            .getCertificate(constructorCertificado.build(
                                    firmadorCertificado));

            certificado.checkValidity();
            certificado.verify(llavesUsuario.getPublic());

            return certificado;
        } catch (IOException | OperatorCreationException excepcion) {
            throw new GeneralSecurityException(
                    "No se pudo generar el certificado del usuario.",
                    excepcion);
        }
    }
}
