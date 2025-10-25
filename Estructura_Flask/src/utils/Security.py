from decouple import config

import datetime 
import jwt #* sigue un estandar para representar informacion de forma segura entre dos partes 
import pytz 
import traceback

# Logger
from src.utils.Logger import Logger


class Security():

    secret = config('JWT_KEY')
    tz = pytz.timezone("America/Lima")
    @classmethod
    def generate_token(cls, authenticated_user):
        try:
            payload = { #* son los datos 
                'iat': datetime.datetime.now(tz=cls.tz),
                'exp': datetime.datetime.now(tz=cls.tz) + datetime.timedelta(minutes=10),
                'username': authenticated_user.username,
                'fullname': authenticated_user.fullname,
                'roles': ['Administrator', 'Editor']
            }
            return jwt.encode(payload, cls.secret, algorithm="HS256") 
                #! parametros de enconde: 
                    #! payload: aqui los datos van en dict, contiene los datos que queremos que el token tenga 
                    #! key: es la clave privada (algoritmos simetricos una unica clave de encriptacion y desencriptacion) o clave secreta (algoritmos asimetricos dos claves una para encriptar y otra para desencriptar)
                    #! algorithm : define que algoritmo se usara para la encriptacion 
                    #! headers: opcional dict con cabeceras del token 
                #! segun chat gpt Usar HS256 puede estar bien para ciertos casos, pero para entornos de producción muchas veces se usa RS256 o ECDSA
        except Exception as ex:
            Logger.add_to_log("error", str(ex))
            Logger.add_to_log("error", traceback.format_exc())
    #* se optimiza para cuando un metodo cambia el atributo de una clase y no algo de la instancia en si 
    @classmethod
    def verify_token(cls, headers):
        try:
            if 'Authorization' in headers.keys():
                authorization = headers['Authorization']
                encoded_token = authorization.split(" ")[1]
                if ((len(encoded_token) > 0) and (encoded_token.count('.') == 3)):
                    try:
                        payload = jwt.decode(encoded_token, cls.secret, algorithms=["HS256"])
                        roles = list(payload['roles'])
                        if 'Administrator' in roles:
                            return True
                        return False
                    except (jwt.ExpiredSignatureError, jwt.InvalidSignatureError):
                        return False
            return False
        except Exception as ex:
            Logger.add_to_log("error", str(ex))
            Logger.add_to_log("error", traceback.format_exc())*
